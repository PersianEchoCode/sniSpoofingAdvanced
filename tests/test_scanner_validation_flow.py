# tests/test_scanner_validation_flow.py
import pathlib
import sys
import types
import unittest
from unittest.mock import AsyncMock, patch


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
            raise RuntimeError("recv should not be called in scanner validation tests")

        def send(self, *args, **kwargs):
            return None

    pydivert_stub.Packet = FakePacket
    pydivert_stub.WinDivert = FakeWinDivert
    sys.modules["pydivert"] = pydivert_stub


import scanner
from state_manager import state


class ScannerValidationFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        state.clear_working_config()

    async def asyncTearDown(self):
        state.clear_working_config()

    async def test_failed_xray_validation_does_not_persist_candidate_config(self):
        config = {
            "FAKE_SNI": "old.example.com",
            "CONNECT_IP": "1.1.1.1",
            "VERIFIED_LIST": [],
        }
        batch = [(b"cloudflare.com", "104.16.132.229")]

        with patch.object(scanner, "test_config", AsyncMock(return_value=True)), \
             patch.object(scanner, "test_xray_connectivity", AsyncMock(return_value=False)), \
             patch.object(scanner, "save_config") as save_config_mock:
            result = await scanner.scan_and_validate_batch(
                batch,
                config,
                ["trojan://demo"],
                443,
                lambda *args, **kwargs: None,
                lambda **kwargs: None,
            )

        self.assertFalse(result)
        self.assertEqual(config["FAKE_SNI"], "old.example.com")
        self.assertEqual(config["CONNECT_IP"], "1.1.1.1")
        self.assertEqual(config["VERIFIED_LIST"], [])
        save_config_mock.assert_not_called()
        self.assertEqual(state.current_working_sni, b"")
        self.assertEqual(state.current_working_ip, "")

    async def test_successful_xray_validation_persists_candidate_config(self):
        config = {
            "FAKE_SNI": "",
            "CONNECT_IP": "",
            "VERIFIED_LIST": [],
        }
        batch = [(b"cloudflare.com", "104.16.132.229")]

        with patch.object(scanner, "test_config", AsyncMock(return_value=True)), \
             patch.object(scanner, "test_xray_connectivity", AsyncMock(return_value=True)), \
             patch.object(scanner, "save_config") as save_config_mock:
            result = await scanner.scan_and_validate_batch(
                batch,
                config,
                ["trojan://demo"],
                443,
                lambda *args, **kwargs: None,
                lambda **kwargs: None,
            )

        self.assertTrue(result)
        self.assertEqual(config["FAKE_SNI"], "cloudflare.com")
        self.assertEqual(config["CONNECT_IP"], "104.16.132.229")
        self.assertEqual(len(config["VERIFIED_LIST"]), 1)
        verified_entry = config["VERIFIED_LIST"][0]
        self.assertEqual(verified_entry["CONNECT_IP"], "104.16.132.229")
        self.assertEqual(verified_entry["FAKE_SNI"], "cloudflare.com")
        self.assertEqual(verified_entry["VERIFY_SCORE"], 1)
        self.assertGreaterEqual(verified_entry["LAST_VERIFIED_AT"], 1)
        save_config_mock.assert_called_once_with(config)
        self.assertEqual(state.current_working_sni, b"cloudflare.com")
        self.assertEqual(state.current_working_ip, "104.16.132.229")

    async def test_successful_validation_increments_verified_score_for_existing_route(self):
        config = {
            "FAKE_SNI": "",
            "CONNECT_IP": "",
            "VERIFIED_LIST": [
                {
                    "CONNECT_IP": "104.16.132.229",
                    "FAKE_SNI": "cloudflare.com",
                    "VERIFY_SCORE": 2,
                    "LAST_VERIFIED_AT": 100,
                }
            ],
        }
        batch = [(b"cloudflare.com", "104.16.132.229")]

        with patch.object(scanner, "test_config", AsyncMock(return_value=True)), \
             patch.object(scanner, "test_xray_connectivity", AsyncMock(return_value=True)), \
             patch.object(scanner, "save_config") as save_config_mock:
            result = await scanner.scan_and_validate_batch(
                batch,
                config,
                ["trojan://demo"],
                443,
                lambda *args, **kwargs: None,
                lambda **kwargs: None,
            )

        self.assertTrue(result)
        self.assertEqual(config["VERIFIED_LIST"][0]["VERIFY_SCORE"], 3)
        self.assertGreater(config["VERIFIED_LIST"][0]["LAST_VERIFIED_AT"], 100)
        save_config_mock.assert_called_once_with(config)

    async def test_ranked_verified_routes_are_tried_before_weaker_entries(self):
        config = {
            "VERIFIED_LIST": [
                {
                    "CONNECT_IP": "104.19.229.21",
                    "FAKE_SNI": "weaker.example.com",
                    "VERIFY_SCORE": 1,
                    "LAST_VERIFIED_AT": 100,
                },
                {
                    "CONNECT_IP": "104.20.0.1",
                    "FAKE_SNI": "stronger.example.com",
                    "VERIFY_SCORE": 4,
                    "LAST_VERIFIED_AT": 200,
                },
            ],
        }
        attempts = []
        scanner_lock = asyncio.Lock()

        async def fake_scan_and_validate_batch(batch, *_args, **_kwargs):
            attempts.append(batch)
            return True

        with patch.object(scanner, "test_config", AsyncMock(return_value=False)), \
             patch.object(scanner, "scan_and_validate_batch", side_effect=fake_scan_and_validate_batch), \
             patch.object(scanner, "is_cloudflare_ip", return_value=True):
            result = await scanner.scanner_task(
                config,
                ["trojan://demo"],
                [],
                443,
                scanner_lock,
                lambda *args, **kwargs: None,
                lambda **kwargs: None,
                lambda: None,
                lambda *_args, **_kwargs: None,
            )

        self.assertTrue(result)
        self.assertTrue(attempts)
        self.assertEqual(
            attempts[0],
            [
                (b"stronger.example.com", "104.20.0.1"),
                (b"weaker.example.com", "104.19.229.21"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
