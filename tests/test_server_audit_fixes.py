import base64
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa

import fetch_servers
import sign_manifest
import update_readme_dashboard


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SignManifestFailClosedTests(unittest.TestCase):
    def _write_manifests(self, directory: str) -> None:
        for name in ("servers_meta.json", "servers.json"):
            with open(os.path.join(directory, name), "w", encoding="utf-8") as f:
                json.dump({"servers": []}, f)

    def test_main_fails_closed_when_secret_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_manifests(tmp)
            err = io.StringIO()
            with mock.patch.dict(os.environ, {"MANIFEST_SIGNING_PRIVATE_KEY": ""}, clear=False), \
                 redirect_stderr(err):
                rc = sign_manifest.main([tmp])
            self.assertEqual(rc, 1)
            self.assertIn("refusing to publish unsigned", err.getvalue().lower())
            self.assertFalse(os.path.exists(os.path.join(tmp, "servers_meta.json.sig")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "servers.json.sig")))

    def test_main_fails_closed_when_manifest_file_missing(self):
        key = Ed25519PrivateKey.generate()
        seed_b64 = base64.b64encode(
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "servers_meta.json"), "w", encoding="utf-8") as f:
                json.dump({"servers": []}, f)
            err = io.StringIO()
            with mock.patch.dict(os.environ, {"MANIFEST_SIGNING_PRIVATE_KEY": seed_b64}, clear=False), \
                 redirect_stderr(err):
                rc = sign_manifest.main([tmp])
            self.assertEqual(rc, 1)
            self.assertIn("servers.json", err.getvalue())

    def test_pem_ed25519_key_signs_and_verifies(self):
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")
        pub = key.public_key()
        with tempfile.TemporaryDirectory() as tmp:
            self._write_manifests(tmp)
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"MANIFEST_SIGNING_PRIVATE_KEY": pem}, clear=False), \
                 redirect_stdout(out):
                rc = sign_manifest.main([tmp])
            self.assertEqual(rc, 0)
            for name in ("servers_meta.json", "servers.json"):
                with open(os.path.join(tmp, name), "rb") as f:
                    raw = f.read()
                with open(os.path.join(tmp, name + ".sig"), encoding="ascii") as f:
                    sig = base64.b64decode(f.read().strip())
                pub.verify(sig, raw)

    def test_non_ed25519_pem_key_rejected(self):
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = rsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")
        with self.assertRaisesRegex(ValueError, "Ed25519"):
            sign_manifest.load_private_key(pem)

    def test_invalid_raw_seed_length_rejected(self):
        short_b64 = base64.b64encode(b"too-short").decode("ascii")
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            sign_manifest.load_private_key(short_b64)


class ReadmeDashboardTests(unittest.TestCase):
    SAMPLE_README = (
        "# Header\n\n"
        "<!-- AUTO-DASHBOARD:START -->\nold\n<!-- AUTO-DASHBOARD:END -->\n\n"
        "Footer\n"
    )

    def test_update_readme_renders_counts_and_is_idempotent(self):
        metadata = {
            "servers": [
                {"country": "Japan", "flag_emoji": "🇯🇵", "protocol": "tcp"},
                {"country": "Japan", "flag_emoji": "🇯🇵", "protocol": "udp"},
                {"country": "France", "flag_emoji": "🇫🇷", "protocol": "tcp"},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, "servers_meta.json")
            readme_path = os.path.join(tmp, "README.md")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(metadata, f)
            with open(readme_path, "w", encoding="utf-8") as f:
                f.write(self.SAMPLE_README)

            self.assertTrue(update_readme_dashboard.update_readme(meta_path, readme_path))
            with open(readme_path, encoding="utf-8") as f:
                content = f.read()
            self.assertIn("<h1>3</h1>", content)
            self.assertIn("<h1>2</h1>", content)  # countries and TCP
            self.assertIn("🇯🇵 Japan | **2**", content)
            self.assertIn("🇫🇷 France | **1**", content)
            self.assertIn("66.7%", content)
            self.assertIn("33.3%", content)
            self.assertIn("# Header", content)
            self.assertIn("Footer", content)
            # Second run makes no changes.
            self.assertFalse(update_readme_dashboard.update_readme(meta_path, readme_path))

    def test_clean_cell_strips_markdown_and_html_injection(self):
        cleaned = update_readme_dashboard.clean_cell("Japan|<script>`evil`\n[x]")
        self.assertNotIn("|", cleaned)
        self.assertNotIn("<", cleaned)
        self.assertNotIn("`", cleaned)
        self.assertNotIn("[", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertEqual(update_readme_dashboard.clean_cell("   "), "Unknown")

    def test_empty_server_list_renders_zero_percent(self):
        rendered = update_readme_dashboard.render_dashboard({"servers": []})
        self.assertIn("<h1>0</h1>", rendered)
        self.assertIn("0.0%", rendered)

    def test_missing_markers_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, "servers_meta.json")
            readme_path = os.path.join(tmp, "README.md")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"servers": []}, f)
            with open(readme_path, "w", encoding="utf-8") as f:
                f.write("# No markers here\n")
            with self.assertRaises(ValueError):
                update_readme_dashboard.update_readme(meta_path, readme_path)


class SafetyGuardAndCollectorAuditTests(unittest.TestCase):
    def test_safety_guard_returns_nonzero_and_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "dist")
            os.makedirs(out_dir)
            sentinel = os.path.join(out_dir, "servers_meta.json")
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write('{"preserved":true}')

            stdout = io.StringIO()
            with mock.patch.object(fetch_servers, "fetch_vpngate", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_riseup", return_value=[]), \
                 mock.patch.object(fetch_servers, "OUTPUT_DIR", out_dir), \
                 mock.patch.object(fetch_servers, "MIN_SERVERS_THRESHOLD", 5), \
                 mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False), \
                 redirect_stdout(stdout):
                rc = fetch_servers.main()

            self.assertEqual(rc, 2)
            self.assertIn("::error::Safety guard triggered", stdout.getvalue())
            with open(sentinel, encoding="utf-8") as f:
                self.assertEqual(f.read(), '{"preserved":true}')

    def test_riseup_gateway_has_non_empty_country_fallback(self):
        provider_resp = mock.Mock()
        provider_resp.json.return_value = {
            "api_uri": "https://api.example.org",
            "api_version": "3",
            "ca_cert_uri": "https://example.org/ca.crt",
        }
        ca_resp = mock.Mock(text="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        gateways_resp = mock.Mock()
        gateways_resp.json.return_value = {
            "locations": {"paris": {"country_code": "FR", "name": "Paris"}},
            "openvpn_configuration": {},
            "gateways": [{
                "ip_address": "198.51.100.20",
                "location": "paris",
                "capabilities": {
                    "transport": [{"type": "openvpn", "protocols": ["udp"], "ports": ["1194"]}]
                },
            }],
        }
        cert_resp = mock.Mock(
            text=(
                "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
                "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----\n"
            )
        )
        for resp in (provider_resp, ca_resp, gateways_resp, cert_resp):
            resp.raise_for_status.return_value = None

        with mock.patch.object(
            fetch_servers.requests,
            "get",
            side_effect=[provider_resp, ca_resp, gateways_resp, cert_resp],
        ):
            candidates = fetch_servers.fetch_leap_provider("RiseupVPN", "https://riseup.net/provider.json", "riseup")

        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["country"], "Paris")
        self.assertEqual(candidates[0]["country_code"], "FR")


class WorkflowConfigurationTests(unittest.TestCase):
    def test_update_workflow_uses_sign_manifest_and_dashboard_scripts(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/update.yml"), encoding="utf-8") as f:
            content = f.read()
        self.assertIn("cron: '17,47 * * * *'", content)
        self.assertIn("python3 sign_manifest.py dist", content)
        self.assertNotIn("publishing unsigned manifests", content)
        self.assertIn("servers_meta.json.sig servers.json.sig", content)
        self.assertIn("python3 update_readme_dashboard.py dist/servers_meta.json README.md", content)

    def test_readme_workflow_has_no_broken_data_branch_push_trigger(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/update-readme-dashboard.yml"), encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("branches:\n      - data", content)
        self.assertIn("workflow_dispatch:", content)
        self.assertIn("python3 update_readme_dashboard.py /tmp/servers_meta.json README.md", content)


if __name__ == "__main__":
    unittest.main()
