# tests/test_socket_setup.py
import pathlib
import sys
import unittest


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import socket_setup


class FakeSocket:
    def __init__(self, failing_hosts=None):
        self.failing_hosts = set(failing_hosts or [])
        self.bound_address = None

    def bind(self, address):
        host, _port = address
        if host in self.failing_hosts:
            error = OSError(10049, "The requested address is not valid in its context")
            error.winerror = 10049
            raise error
        self.bound_address = address


class BindSocketToAvailableInterfaceTests(unittest.TestCase):
    def test_uses_preferred_ip_when_it_is_bindable(self):
        fake_socket = FakeSocket()

        original_get_default_interface_ipv4 = socket_setup.get_default_interface_ipv4
        socket_setup.get_default_interface_ipv4 = lambda _destination: "192.168.1.20"
        try:
            bound_ip, warning_message = socket_setup.bind_socket_to_available_interface(
                fake_socket,
                "192.168.1.10",
                "104.19.229.21",
            )
        finally:
            socket_setup.get_default_interface_ipv4 = original_get_default_interface_ipv4

        self.assertEqual(bound_ip, "192.168.1.10")
        self.assertIsNone(warning_message)
        self.assertEqual(fake_socket.bound_address, ("192.168.1.10", 0))

    def test_falls_back_to_refreshed_interface_when_preferred_ip_is_invalid(self):
        fake_socket = FakeSocket(failing_hosts={"192.168.1.10"})

        original_get_default_interface_ipv4 = socket_setup.get_default_interface_ipv4
        socket_setup.get_default_interface_ipv4 = lambda destination: (
            "192.168.1.20" if destination == "104.19.229.21" else "192.168.1.30"
        )
        try:
            bound_ip, warning_message = socket_setup.bind_socket_to_available_interface(
                fake_socket,
                "192.168.1.10",
                "104.19.229.21",
            )
        finally:
            socket_setup.get_default_interface_ipv4 = original_get_default_interface_ipv4

        self.assertEqual(bound_ip, "192.168.1.20")
        self.assertIn("192.168.1.10", warning_message)
        self.assertIn("192.168.1.20", warning_message)
        self.assertEqual(fake_socket.bound_address, ("192.168.1.20", 0))

    def test_bind_with_refresh_retries_after_stale_preferred_ip_failure(self):
        fake_socket = FakeSocket()
        calls = []

        original_bind_socket_to_available_interface = socket_setup.bind_socket_to_available_interface

        def fake_bind(sock, preferred_ip, destination_ip):
            calls.append((preferred_ip, destination_ip))
            if preferred_ip == "192.168.1.10":
                error = OSError(10049, "The requested address is not valid in its context")
                error.winerror = 10049
                raise error
            sock.bind(("192.168.1.20", 0))
            return "192.168.1.20", None

        socket_setup.bind_socket_to_available_interface = fake_bind
        try:
            bound_ip, warning_message = socket_setup.bind_socket_with_refresh(
                fake_socket,
                "192.168.1.10",
                "104.19.229.21",
            )
        finally:
            socket_setup.bind_socket_to_available_interface = original_bind_socket_to_available_interface

        self.assertEqual(
            calls,
            [
                ("192.168.1.10", "104.19.229.21"),
                (None, "104.19.229.21"),
            ],
        )
        self.assertEqual(bound_ip, "192.168.1.20")
        self.assertIn("192.168.1.10", warning_message)
        self.assertIn("192.168.1.20", warning_message)
        self.assertEqual(fake_socket.bound_address, ("192.168.1.20", 0))


if __name__ == "__main__":
    unittest.main()
