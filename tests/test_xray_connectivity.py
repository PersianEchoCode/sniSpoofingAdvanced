# tests/test_xray_connectivity.py
import asyncio
import base64
import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


if "pydivert" not in sys.modules:
    pydivert_stub = types.ModuleType("pydivert")

    class FakePacket:
        pass

    class FakeWinDivert:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def recv(self, *args, **kwargs):
            raise RuntimeError("recv should not be called in xray connectivity tests")

        def send(self, *args, **kwargs):
            return None

    pydivert_stub.Packet = FakePacket
    pydivert_stub.WinDivert = FakeWinDivert
    sys.modules["pydivert"] = pydivert_stub


import connectivity_test
from state_manager import state


class FakeProcess:
    def __init__(self, stdout=b""):
        self._stdout = stdout
        self.terminated = False

    async def communicate(self):
        return self._stdout, b""

    def terminate(self):
        self.terminated = True

    async def wait(self):
        return 0


class XrayConnectivityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        state.clear_working_config()
        state.resume_auto_rescan("xray_validation")

    async def asyncTearDown(self):
        state.clear_working_config()
        state.resume_auto_rescan("xray_validation")

    def build_vmess_url(self):
        payload = {
            "v": "2",
            "ps": "vmess-demo",
            "add": "127.0.0.1",
            "port": "40443",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": "0",
            "net": "ws",
            "type": "none",
            "host": "cdn.example.com",
            "path": "/socket",
            "tls": "tls",
            "sni": "cdn.example.com",
        }
        encoded_payload = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ).decode("utf-8").rstrip("=")
        return f"vmess://{encoded_payload}"

    async def test_tests_all_configs_and_writes_only_successful_entries(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(state.resume_auto_rescan, "xray_validation")

        xray_dir = os.path.join(temp_dir.name, "Xray")
        os.makedirs(xray_dir)
        xray_path = os.path.join(xray_dir, "xray.exe")
        with open(xray_path, "wb") as handle:
            handle.write(b"xray")

        trojan_url = "trojan://secret@127.0.0.1:40443?security=tls&sni=demo.example.com#trojan"
        vless_url = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:40443?security=tls&sni=vless.example.com#vless"
        vmess_url = self.build_vmess_url()
        logs = []
        curl_http_codes = iter(["204", "503", "204"])
        xray_launches = []
        curl_calls = []
        auto_rescan_pause_states = []

        def fake_log(message, level="INFO", **kwargs):
            logs.append((message, level, kwargs))

        async def fake_sleep(*args, **kwargs):
            return None

        async def fake_create_subprocess_exec(*args, **kwargs):
            auto_rescan_pause_states.append(state.is_auto_rescan_paused())
            if args[0] == "curl":
                curl_calls.append(args)
                return FakeProcess(stdout=next(curl_http_codes).encode("utf-8"))
            xray_launches.append(args)
            return FakeProcess()

        with patch.object(connectivity_test, "get_exe_dir", return_value=temp_dir.name), \
             patch.object(connectivity_test, "resolve_bundled_asset_path", return_value=xray_path), \
             patch.object(connectivity_test.asyncio, "sleep", side_effect=fake_sleep), \
             patch.object(connectivity_test.asyncio, "create_subprocess_exec", side_effect=fake_create_subprocess_exec):
            result = await connectivity_test.test_xray_connectivity(
                [trojan_url, vless_url, vmess_url],
                fake_log,
            )

        self.assertTrue(result)
        self.assertEqual(len(xray_launches), 3)
        self.assertEqual(len(curl_calls), 3)
        self.assertTrue(auto_rescan_pause_states)
        self.assertTrue(all(auto_rescan_pause_states))
        self.assertFalse(state.is_auto_rescan_paused())

        connected_file = os.path.join(temp_dir.name, "connected.txt")
        with open(connected_file, "r", encoding="utf-8") as handle:
            self.assertEqual(
                handle.read(),
                f"{trojan_url}\n{vmess_url}\n",
            )

        saved_messages = [message for message, _level, _kwargs in logs if "connected.txt" in message]
        self.assertTrue(saved_messages)

    async def test_returns_true_and_logs_client_guidance_when_no_configs_exist(self):
        logs = []

        def fake_log(message, level="INFO", **kwargs):
            logs.append((message, level, kwargs))

        result = await connectivity_test.test_xray_connectivity([], fake_log)

        self.assertTrue(result)
        self.assertIn(("xray_validation_skipped_no_configs", "WARNING", {}), logs)
        self.assertIn(("xray_validation_skipped_service_ready", "INFO", {}), logs)
        self.assertIn(("xray_validation_skipped_client_hint", "INFO", {}), logs)
        self.assertFalse(state.is_auto_rescan_paused())

    async def test_returns_false_when_no_config_passes(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(state.resume_auto_rescan, "xray_validation")

        xray_dir = os.path.join(temp_dir.name, "Xray")
        os.makedirs(xray_dir)
        xray_path = os.path.join(xray_dir, "xray.exe")
        with open(xray_path, "wb") as handle:
            handle.write(b"xray")

        logs = []

        def fake_log(message, level="INFO", **kwargs):
            logs.append((message, level, kwargs))

        async def fake_sleep(*args, **kwargs):
            return None

        async def fake_create_subprocess_exec(*args, **kwargs):
            if args[0] == "curl":
                return FakeProcess(stdout=b"503")
            return FakeProcess()

        with patch.object(connectivity_test, "get_exe_dir", return_value=temp_dir.name), \
             patch.object(connectivity_test, "resolve_bundled_asset_path", return_value=xray_path), \
             patch.object(connectivity_test.asyncio, "sleep", side_effect=fake_sleep), \
             patch.object(connectivity_test.asyncio, "create_subprocess_exec", side_effect=fake_create_subprocess_exec):
            result = await connectivity_test.test_xray_connectivity(
                ["trojan://secret@127.0.0.1:40443?security=tls&sni=demo.example.com#trojan"],
                fake_log,
            )

        self.assertFalse(result)
        self.assertFalse(os.path.exists(os.path.join(temp_dir.name, "connected.txt")))
        self.assertIn(("xray_all_fail", "ERROR", {"max": 1}), logs)
        self.assertFalse(state.is_auto_rescan_paused())

    async def test_stops_validation_when_relayed_client_traffic_confirms_route(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(state.resume_auto_rescan, "xray_validation")

        xray_dir = os.path.join(temp_dir.name, "Xray")
        os.makedirs(xray_dir)
        xray_path = os.path.join(xray_dir, "xray.exe")
        with open(xray_path, "wb") as handle:
            handle.write(b"xray")

        route_key = (b"health-check.hcaptcha.com", "104.19.230.21")
        state.update_working_config(*route_key)
        logs = []
        xray_launches = []
        curl_calls = []
        sleep_call_count = 0

        def fake_log(message, level="INFO", **kwargs):
            logs.append((message, level, kwargs))

        async def fake_sleep(*args, **kwargs):
            nonlocal sleep_call_count
            sleep_call_count += 1
            if sleep_call_count in (1, 2):
                state.note_client_activity(route_key)
            return None

        async def fake_create_subprocess_exec(*args, **kwargs):
            if args[0] == "curl":
                curl_calls.append(args)
                return FakeProcess(stdout=b"204")
            xray_launches.append(args)
            return FakeProcess()

        with patch.object(connectivity_test, "get_exe_dir", return_value=temp_dir.name), \
             patch.object(connectivity_test, "resolve_bundled_asset_path", return_value=xray_path), \
             patch.object(connectivity_test.asyncio, "sleep", side_effect=fake_sleep), \
             patch.object(connectivity_test.asyncio, "create_subprocess_exec", side_effect=fake_create_subprocess_exec):
            result = await connectivity_test.test_xray_connectivity(
                ["trojan://secret@127.0.0.1:40443?security=tls&sni=demo.example.com#trojan"],
                fake_log,
                min_client_activity_events=2,
                min_client_route_age_seconds=0.0,
            )

        self.assertTrue(result)
        self.assertEqual(len(xray_launches), 1)
        self.assertEqual(len(curl_calls), 0)
        self.assertIn(("xray_validation_short_circuit", "INFO", {}), logs)
        self.assertFalse(os.path.exists(os.path.join(temp_dir.name, "connected.txt")))
        self.assertFalse(state.is_auto_rescan_paused())


if __name__ == "__main__":
    unittest.main()
