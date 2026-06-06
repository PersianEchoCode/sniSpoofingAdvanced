# tests/test_config_loader.py
import os
import tempfile
import unittest

import config_loader


class ResolveBundledAssetPathTests(unittest.TestCase):
    def test_prefers_bundle_directory_for_packaged_assets(self):
        with tempfile.TemporaryDirectory() as bundle_dir:
            executable_dir = os.path.join(bundle_dir, "exe")
            source_dir = os.path.join(bundle_dir, "src")
            os.makedirs(executable_dir)
            os.makedirs(source_dir)

            bundled_xray_dir = os.path.join(bundle_dir, "Xray")
            os.makedirs(bundled_xray_dir)
            bundled_xray_path = os.path.join(bundled_xray_dir, "xray.exe")
            with open(bundled_xray_path, "wb") as handle:
                handle.write(b"xray")

            original_get_bundle_dir = config_loader.get_bundle_dir
            original_get_exe_dir = config_loader.get_exe_dir
            original_get_source_dir = config_loader.get_source_dir
            try:
                config_loader.get_bundle_dir = lambda: bundle_dir
                config_loader.get_exe_dir = lambda: executable_dir
                config_loader.get_source_dir = lambda: source_dir

                resolved_path = config_loader.resolve_bundled_asset_path("Xray", "xray.exe")
            finally:
                config_loader.get_bundle_dir = original_get_bundle_dir
                config_loader.get_exe_dir = original_get_exe_dir
                config_loader.get_source_dir = original_get_source_dir

            self.assertEqual(resolved_path, bundled_xray_path)

    def test_falls_back_to_executable_directory_when_bundle_asset_is_missing(self):
        with tempfile.TemporaryDirectory() as base_dir:
            bundle_dir = os.path.join(base_dir, "bundle")
            executable_dir = os.path.join(base_dir, "exe")
            source_dir = os.path.join(base_dir, "src")
            os.makedirs(bundle_dir)
            os.makedirs(executable_dir)
            os.makedirs(source_dir)

            executable_xray_dir = os.path.join(executable_dir, "Xray")
            os.makedirs(executable_xray_dir)
            executable_xray_path = os.path.join(executable_xray_dir, "xray.exe")
            with open(executable_xray_path, "wb") as handle:
                handle.write(b"xray")

            original_get_bundle_dir = config_loader.get_bundle_dir
            original_get_exe_dir = config_loader.get_exe_dir
            original_get_source_dir = config_loader.get_source_dir
            try:
                config_loader.get_bundle_dir = lambda: bundle_dir
                config_loader.get_exe_dir = lambda: executable_dir
                config_loader.get_source_dir = lambda: source_dir

                resolved_path = config_loader.resolve_bundled_asset_path("Xray", "xray.exe")
            finally:
                config_loader.get_bundle_dir = original_get_bundle_dir
                config_loader.get_exe_dir = original_get_exe_dir
                config_loader.get_source_dir = original_get_source_dir

            self.assertEqual(resolved_path, executable_xray_path)


if __name__ == "__main__":
    unittest.main()
