# tests/test_notification_sound.py
import os
import tempfile
import unittest

import notification_sound


class ResolveRuntimeAssetPathTests(unittest.TestCase):
    def test_prefers_bundle_directory_when_asset_exists(self):
        with tempfile.TemporaryDirectory() as bundle_dir:
            bundled_file = os.path.join(bundle_dir, notification_sound.NOTIFICATION_SOUND_FILE)
            with open(bundled_file, "wb") as handle:
                handle.write(b"test")

            resolved_path = notification_sound.resolve_runtime_asset_path(
                notification_sound.NOTIFICATION_SOUND_FILE,
                bundle_dir=bundle_dir,
                executable_dir="C:\\missing-exe-dir",
                module_dir="C:\\missing-module-dir",
            )

            self.assertEqual(resolved_path, bundled_file)

    def test_falls_back_to_executable_directory_when_bundle_is_missing(self):
        with tempfile.TemporaryDirectory() as executable_dir:
            executable_file = os.path.join(executable_dir, notification_sound.NOTIFICATION_SOUND_FILE)
            with open(executable_file, "wb") as handle:
                handle.write(b"test")

            resolved_path = notification_sound.resolve_runtime_asset_path(
                notification_sound.NOTIFICATION_SOUND_FILE,
                bundle_dir="C:\\missing-bundle-dir",
                executable_dir=executable_dir,
                module_dir="C:\\missing-module-dir",
            )

            self.assertEqual(resolved_path, executable_file)


class PlayNotificationSoundOnceTests(unittest.TestCase):
    def setUp(self):
        notification_sound.reset_notification_sound_state()

    def tearDown(self):
        notification_sound.reset_notification_sound_state()

    def test_starts_background_thread_only_once(self):
        created_threads = []

        class FakeThread:
            def __init__(self, target, args, daemon):
                self.target = target
                self.args = args
                self.daemon = daemon
                self.started = False
                created_threads.append(self)

            def start(self):
                self.started = True

        original_thread_class = notification_sound.threading.Thread
        notification_sound.threading.Thread = FakeThread
        try:
            first_call = notification_sound.play_notification_sound_once()
            second_call = notification_sound.play_notification_sound_once()
        finally:
            notification_sound.threading.Thread = original_thread_class

        self.assertTrue(first_call)
        self.assertFalse(second_call)
        self.assertEqual(len(created_threads), 1)
        self.assertTrue(created_threads[0].started)
        self.assertTrue(created_threads[0].daemon)


class PrepareSoundFileForPlaybackTests(unittest.TestCase):
    def test_returns_original_path_when_not_frozen(self):
        with tempfile.TemporaryDirectory() as working_dir:
            sound_file = os.path.join(working_dir, notification_sound.NOTIFICATION_SOUND_FILE)
            with open(sound_file, "wb") as handle:
                handle.write(b"test")

            playback_path, should_delete = notification_sound.prepare_sound_file_for_playback(
                sound_file,
                frozen=False,
                bundle_dir=working_dir,
            )

            self.assertEqual(playback_path, sound_file)
            self.assertFalse(should_delete)

    def test_copies_bundled_sound_to_temp_file_when_frozen(self):
        with tempfile.TemporaryDirectory() as bundle_dir:
            sound_file = os.path.join(bundle_dir, notification_sound.NOTIFICATION_SOUND_FILE)
            with open(sound_file, "wb") as handle:
                handle.write(b"bundle-audio")

            playback_path, should_delete = notification_sound.prepare_sound_file_for_playback(
                sound_file,
                frozen=True,
                bundle_dir=bundle_dir,
            )

            self.assertNotEqual(playback_path, sound_file)
            self.assertTrue(should_delete)
            self.assertTrue(playback_path.endswith(".mp3"))
            with open(playback_path, "rb") as handle:
                self.assertEqual(handle.read(), b"bundle-audio")

            os.remove(playback_path)


if __name__ == "__main__":
    unittest.main()
