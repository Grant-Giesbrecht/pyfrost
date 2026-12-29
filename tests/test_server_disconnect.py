import unittest
from unittest.mock import Mock, patch

from pyfrost import pf_server as server


class ServerDisconnectTests(unittest.TestCase):
    def setUp(self):
        directory = patch.object(server, "user_directory", {})
        directory.start()
        self.addCleanup(directory.stop)
        with patch.object(server.rsa, "newkeys", return_value=(None, None)):
            self.agent = server.ServerAgent(Mock(), 1, Mock(), None)
        self.agent.db = Mock()

    def run_until_disconnect(self, *reads):
        # A read past EOF fails immediately instead of hanging the test.
        self.agent.sock.recv.side_effect = reads
        self.agent.run()
        self.assertEqual(self.agent.sock.recv.call_count, len(reads))
        self.assertEqual(self.agent.state, server.ServerAgent.TS_EXIT)
        self.agent.sock.close.assert_called_once_with()

    def test_eof_before_handshake(self):
        self.run_until_disconnect(b"")

    def test_eof_while_waiting_for_login(self):
        self.agent.state = server.ServerAgent.TS_LOGIN
        self.run_until_disconnect(b"")
        self.agent.log.error.assert_not_called()

    def test_eof_in_partial_packet_preserves_other_sessions(self):
        self.agent.state = server.ServerAgent.TS_MAIN
        other = server.DirectoryEntry()
        server.user_directory["alice"] = [other]
        self.agent.set_auth_user("alice")
        self.agent.notes.append("pending")
        self.run_until_disconnect(b"\x01\x10x", b"")
        self.assertIsNone(self.agent.auth_user)
        self.assertEqual(self.agent.notes, [])
        self.assertEqual(len(server.user_directory["alice"]), 1)
        self.assertIs(server.user_directory["alice"][0], other)

    def test_reset_during_command_aborts_dispatch(self):
        self.agent.state = server.ServerAgent.TS_MAIN
        self.agent.set_auth_user("alice")
        self.agent.execute_sendgc = Mock()
        self.agent.send("SENDGC")
        chunks = [call.args[0] for call in self.agent.sock.send.call_args_list]
        self.agent.send = Mock()
        self.run_until_disconnect(*chunks, ConnectionResetError())
        # A valid split command still gets acknowledged before the next read.
        self.agent.send.assert_called_once_with("ACK")
        self.agent.execute_sendgc.assert_not_called()
        self.assertNotIn("alice", server.user_directory)
