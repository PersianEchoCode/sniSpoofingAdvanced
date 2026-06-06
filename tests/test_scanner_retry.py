# tests/test_scanner_retry.py
import asyncio
import importlib
import pathlib
import sys
import types
import unittest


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
            raise RuntimeError("recv should not be called in scanner retry tests")

        def send(self, *args, **kwargs):
            return None

    pydivert_stub.Packet = FakePacket
    pydivert_stub.WinDivert = FakeWinDivert
    sys.modules["pydivert"] = pydivert_stub


main = importlib.import_module("main")
from state_manager import state


class ScannerRetrySchedulingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main.cancel_scheduled_scanner_retry()
        self.original_delayed_scanner_retry = main.delayed_scanner_retry

    async def asyncTearDown(self):
        main.delayed_scanner_retry = self.original_delayed_scanner_retry
        main.cancel_scheduled_scanner_retry()
        await asyncio.sleep(0)

    async def test_schedule_scanner_retry_creates_only_one_pending_task(self):
        started_delays = []
        blocker = asyncio.Event()

        async def fake_delayed_scanner_retry(delay_seconds):
            started_delays.append(delay_seconds)
            await blocker.wait()

        main.delayed_scanner_retry = fake_delayed_scanner_retry

        first_schedule = main.schedule_scanner_retry(delay_seconds=7)
        second_schedule = main.schedule_scanner_retry(delay_seconds=15)
        await asyncio.sleep(0)

        self.assertTrue(first_schedule)
        self.assertFalse(second_schedule)
        self.assertEqual(started_delays, [7])
        self.assertIsNotNone(state.scanner_retry_task)
        self.assertFalse(state.scanner_retry_task.done())

    async def test_cancel_scheduled_scanner_retry_clears_pending_task(self):
        blocker = asyncio.Event()

        async def fake_delayed_scanner_retry(delay_seconds):
            await blocker.wait()

        main.delayed_scanner_retry = fake_delayed_scanner_retry

        main.schedule_scanner_retry(delay_seconds=5)
        await asyncio.sleep(0)
        pending_task = state.scanner_retry_task

        self.assertIsNotNone(pending_task)

        main.cancel_scheduled_scanner_retry()
        await asyncio.sleep(0)

        self.assertTrue(pending_task.cancelled())
        self.assertIsNone(state.scanner_retry_task)


if __name__ == "__main__":
    unittest.main()
