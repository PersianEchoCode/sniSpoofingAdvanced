# tests/test_connection_errors.py
import pathlib
import sys
import unittest


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import connection_errors


class DescribeConnectErrorTests(unittest.TestCase):
    def test_formats_async_timeout_as_actionable_message(self):
        message = connection_errors.describe_connect_error("104.19.229.21", 443, TimeoutError())

        self.assertIn("104.19.229.21:443", message)
        self.assertIn("did not answer before the timeout", message)
        self.assertIn("only re-scans when the disruption persists", message)

    def test_formats_winerror_121_as_network_delay_explanation(self):
        error = OSError(121, "The semaphore timeout period has expired")
        error.winerror = 121

        message = connection_errors.describe_connect_error("104.19.229.21", 443, error)

        self.assertIn("WinError 121", message)
        self.assertIn("network was too slow", message)
        self.assertIn("Cloudflare path issues", message)

    def test_formats_winerror_10054_as_connection_reset_message(self):
        error = OSError(10054, "An existing connection was forcibly closed by the remote host")
        error.winerror = 10054

        message = connection_errors.describe_connect_error("104.19.229.21", 443, error)

        self.assertIn("WinError 10054", message)
        self.assertIn("reset unexpectedly", message)
        self.assertIn("several failure waves", message)

    def test_formats_winerror_1232_as_local_network_unavailable_message(self):
        error = OSError(1232, "The network location cannot be reached")
        error.winerror = 1232

        message = connection_errors.describe_connect_error("104.19.229.21", 443, error)

        self.assertIn("WinError 1232", message)
        self.assertIn("network location is unavailable", message)
        self.assertIn("local interface", message)


class DescribeRuntimeSocketErrorTests(unittest.TestCase):
    def test_formats_runtime_winerror_10054_as_human_readable_message(self):
        error = OSError(10054, "An existing connection was forcibly closed by the remote host")
        error.winerror = 10054

        message = connection_errors.describe_runtime_socket_error(error, "traffic relay")

        self.assertIn("traffic relay", message)
        self.assertIn("WinError 10054", message)
        self.assertIn("remote side", message)

    def test_formats_runtime_winerror_10060_as_timeout_message(self):
        error = OSError(10060, "A connection attempt failed because the connected party did not properly respond")
        error.winerror = 10060

        message = connection_errors.describe_runtime_socket_error(error, "accepting a new client")

        self.assertIn("accepting a new client", message)
        self.assertIn("WinError 10060", message)
        self.assertIn("timed out", message)


class DescribeUnexpectedPacketTests(unittest.TestCase):
    def test_formats_generic_unexpected_inbound_packet(self):
        message = connection_errors.describe_unexpected_packet("unexpected inbound packet")

        self.assertIn("does not match the expected flow", message)
        self.assertIn("active IP", message)

    def test_formats_seq_mismatch_packet(self):
        message = connection_errors.describe_unexpected_packet(
            "unexpected inbound ack packet, seq not matched! 10 20"
        )

        self.assertIn("ACK/SEQ", message)
        self.assertIn("active IP", message)


class DescribeSocketNotReadyErrorTests(unittest.TestCase):
    def test_uses_close_reason_when_available(self):
        message = connection_errors.describe_socket_not_ready_error(
            "104.19.229.21",
            443,
            "The destination replied with an incompatible packet.",
        )

        self.assertIn("104.19.229.21:443", message)
        self.assertIn("closed before the handshake finished", message)
        self.assertIn("incompatible packet", message)


if __name__ == "__main__":
    unittest.main()
