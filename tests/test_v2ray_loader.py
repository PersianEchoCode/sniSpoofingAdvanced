# tests/test_v2ray_loader.py
import base64
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import config_loader


class V2RayLoaderTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.bundle_dir = os.path.join(self.temp_dir.name, "bundle")
        self.exe_dir = os.path.join(self.temp_dir.name, "exe")
        os.makedirs(self.bundle_dir)
        os.makedirs(self.exe_dir)

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_vmess_url(self, host="remote.example.com", port="443"):
        payload = {
            "v": "2",
            "ps": "demo",
            "add": host,
            "port": str(port),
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

    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_prefers_external_v2ray_txt_and_normalizes_for_local_client(self, mock_exe_dir, mock_bundle_dir):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir

        internal_file = os.path.join(self.bundle_dir, "v2ray.txt")
        with open(internal_file, "w", encoding="utf-8") as handle:
            handle.write("trojan://hidden@bundle.example.com:8443?security=tls&sni=bundle.example.com#bundle\n")

        external_file = os.path.join(self.exe_dir, "v2ray.txt")
        original_external = "trojan://secret@edge.example.com:443?security=tls&sni=edge.example.com#demo"
        with open(external_file, "w", encoding="utf-8") as handle:
            handle.write(original_external + "\n")

        configs = config_loader.load_v2ray_configs()
        expected_config = config_loader.normalize_v2ray_url(original_external)

        self.assertEqual(configs, [expected_config])
        with open(external_file, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), original_external + "\n")

    @patch("config_loader.fetch_remote_text")
    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_fetches_subscription_urls_and_persists_normalized_configs(self, mock_exe_dir, mock_bundle_dir, mock_fetch_remote_text):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir

        raw_vless = "vless://00000000-0000-0000-0000-000000000000@vless.example.com:443?security=tls&sni=vless.example.com#vless"
        raw_vmess = self.make_vmess_url()
        raw_trojan_8443 = "trojan://secret@edge.example.com:8443?security=tls&sni=edge.example.com#skip"
        mock_fetch_remote_text.return_value = f"{raw_vless}\n{raw_vmess}\n{raw_trojan_8443}\n"

        internal_file = os.path.join(self.bundle_dir, "v2ray.txt")
        with open(internal_file, "w", encoding="utf-8") as handle:
            handle.write("https://example.com/subscription.txt\n")

        configs = config_loader.load_v2ray_configs()
        expected_configs = [
            config_loader.normalize_v2ray_url(raw_vless),
            config_loader.normalize_v2ray_url(raw_vmess),
        ]

        self.assertEqual(configs, expected_configs)

        external_file = os.path.join(self.exe_dir, "v2ray.txt")
        self.assertFalse(os.path.exists(external_file))

    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_preserves_source_file_when_no_configs_use_port_443(self, mock_exe_dir, mock_bundle_dir):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir

        external_file = os.path.join(self.exe_dir, "v2ray.txt")
        with open(external_file, "w", encoding="utf-8") as handle:
            handle.write("trojan://secret@edge.example.com:8443?security=tls&sni=edge.example.com#skip\n")
            handle.write("vless://00000000-0000-0000-0000-000000000000@vless.example.com:2053?security=tls&sni=vless.example.com#skip\n")

        configs = config_loader.load_v2ray_configs()

        self.assertEqual(configs, [])
        with open(external_file, "r", encoding="utf-8") as handle:
            self.assertIn("8443", handle.read())

    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_accepts_already_normalized_local_configs(self, mock_exe_dir, mock_bundle_dir):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir

        external_file = os.path.join(self.exe_dir, "v2ray.txt")
        normalized_config = (
            "trojan://secret@127.0.0.1:40443"
            "?security=tls&sni=edge.example.com#demo"
        )
        with open(external_file, "w", encoding="utf-8") as handle:
            handle.write(normalized_config + "\n")

        configs = config_loader.load_v2ray_configs()

        self.assertEqual(configs, [normalized_config])

    @patch("config_loader.fetch_remote_text")
    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_falls_back_to_internal_file_when_external_source_has_no_configs(
        self,
        mock_exe_dir,
        mock_bundle_dir,
        mock_fetch_remote_text,
    ):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir
        mock_fetch_remote_text.return_value = "hcaptcha.com\ncloudflare.com\n"

        external_file = os.path.join(self.exe_dir, "v2ray.txt")
        with open(external_file, "w", encoding="utf-8") as handle:
            handle.write("https://example.com/not-a-subscription.txt\n")

        internal_file = os.path.join(self.bundle_dir, "v2ray.txt")
        raw_internal = "trojan://secret@edge.example.com:443?security=tls&sni=edge.example.com#bundle"
        with open(internal_file, "w", encoding="utf-8") as handle:
            handle.write(raw_internal + "\n")

        configs = config_loader.load_v2ray_configs()

        self.assertEqual(configs, [config_loader.normalize_v2ray_url(raw_internal)])
        with open(external_file, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "https://example.com/not-a-subscription.txt\n")

    @patch("config_loader.get_bundle_dir")
    @patch("config_loader.get_exe_dir")
    def test_returns_empty_if_no_file_found(self, mock_exe_dir, mock_bundle_dir):
        mock_bundle_dir.return_value = self.bundle_dir
        mock_exe_dir.return_value = self.exe_dir

        configs = config_loader.load_v2ray_configs()
        self.assertEqual(configs, [])


if __name__ == "__main__":
    unittest.main()
