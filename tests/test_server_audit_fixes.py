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
            self.assertFalse(os.path.exists(os.path.join(tmp, "servers_meta.json.sig")))

    def test_sign_bundle_rejects_corrupt_json_manifest(self):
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
                f.write("{corrupt-json")
            with open(os.path.join(tmp, "servers.json"), "w", encoding="utf-8") as f:
                json.dump({"servers": []}, f)
            err = io.StringIO()
            with mock.patch.dict(os.environ, {"MANIFEST_SIGNING_PRIVATE_KEY": seed_b64}, clear=False), \
                 redirect_stderr(err):
                rc = sign_manifest.main([tmp])
            self.assertEqual(rc, 1)
            self.assertFalse(os.path.exists(os.path.join(tmp, "servers_meta.json.sig")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "servers.json.sig")))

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
                 mock.patch.object(fetch_servers, "fetch_coopvpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_autoovpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpnbook", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpngateserver", return_value=[]), \
                 mock.patch.object(fetch_servers, "OUTPUT_DIR", out_dir), \
                 mock.patch.object(fetch_servers, "MIN_SERVERS_THRESHOLD", 5), \
                 mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=False), \
                 redirect_stdout(stdout):
                rc = fetch_servers.main()

            self.assertEqual(rc, 2)
            self.assertIn("::error::Safety guard triggered", stdout.getvalue())
            with open(sentinel, encoding="utf-8") as f:
                self.assertEqual(f.read(), '{"preserved":true}')

    def test_safety_guard_blocks_large_fleet_drop_and_provider_wipeout(self):
        import time as _time
        now_unix = int(_time.time())
        # Simulate the real 86 -> 30 incident: previous snapshot had 56 VPNGate + 30 Riseup (86 total),
        # and current run has 0 VPNGate + 30 Riseup (30 >= MIN_SERVERS_THRESHOLD=5, but 65% drop & VPNGate wiped).
        prev_servers = (
            [{"id": f"198_51_100_{i}_1194_tcp", "source": "VPNGate"} for i in range(56)]
            + [{"id": f"riseup_198_51_101_{i}_1194_udp", "source": "riseup"} for i in range(30)]
        )
        riseup_candidates = [
            {
                "ovpn_text": f"client\ndev tun\nproto udp\nremote 198.51.101.{i + 1} 1194\n",
                "country": "France",
                "country_code": "FR",
                "source": "riseup",
                "requires_auth": False,
            }
            for i in range(30)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "dist")
            os.makedirs(out_dir)
            sentinel = os.path.join(out_dir, "servers_meta.json")
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write('{"preserved":true}')
            prev_meta_path = os.path.join(tmp, "prev_meta.json")
            with open(prev_meta_path, "w", encoding="utf-8") as f:
                json.dump({"last_updated_unix": now_unix - 1800, "total_servers": 86, "servers": prev_servers}, f)

            stdout = io.StringIO()
            with mock.patch.object(fetch_servers, "fetch_vpngate", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_riseup", return_value=riseup_candidates), \
                 mock.patch.object(fetch_servers, "fetch_coopvpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_autoovpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpnbook", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpngateserver", return_value=[]), \
                 mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 35)), \
                 mock.patch.object(fetch_servers, "OUTPUT_DIR", out_dir), \
                 mock.patch.dict(
                     os.environ,
                     {"RUN_E2E_TESTS": "0", "PREV_META_PATH": prev_meta_path, "GITHUB_ACTIONS": "true"},
                     clear=False,
                 ), \
                 redirect_stdout(stdout):
                rc = fetch_servers.main()

            self.assertEqual(rc, 2)
            self.assertIn("Safety guard triggered", stdout.getvalue())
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

    def test_riseup_gateway_does_not_duplicate_baseline_directives(self):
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
            "openvpn_configuration": {"nobind": True, "persist-key": True, "persist_tun": True, "verb": 3},
            "gateways": [{
                "ip_address": "198.51.100.21",
                "location": "paris",
                "capabilities": {
                    "transport": [{"type": "openvpn", "protocols": ["udp"], "ports": ["53"]}]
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

        lines = candidates[0]["ovpn_text"].splitlines()
        self.assertEqual(lines.count("nobind"), 1)
        self.assertEqual(lines.count("persist-key"), 1)
        self.assertEqual(lines.count("persist-tun"), 1)
        self.assertIn("verb 3", lines)


class WorkflowConfigurationTests(unittest.TestCase):
    def test_update_workflow_uses_sign_manifest_and_dashboard_scripts(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/update.yml"), encoding="utf-8") as f:
            content = f.read()
        self.assertIn("cron: '17 */2 * * *'", content)
        self.assertIn("id: schedule_guard", content)
        self.assertIn("paths-ignore:", content)
        self.assertIn("'README.md'", content)
        self.assertIn("python3 sign_manifest.py dist", content)
        self.assertNotIn("publishing unsigned manifests", content)
        self.assertIn("servers_meta.json.sig servers.json.sig", content)
        self.assertIn("python3 update_readme_dashboard.py dist/servers_meta.json README.md", content)
        self.assertIn("git show FETCH_HEAD:history.json", content)
        self.assertNotIn("git show origin/data:", content)
        self.assertIn("always() && (needs.collect.result == 'failure' || needs.publish.result == 'failure')", content)
        with open(os.path.join(REPO_ROOT, ".github/workflows/validate.yml"), encoding="utf-8") as vf:
            vcontent = vf.read()
        self.assertIn("paths-ignore:", vcontent)
        self.assertIn("'README.md'", vcontent)

    def test_readme_workflow_has_no_broken_data_branch_push_trigger(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/update-readme-dashboard.yml"), encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("branches:\n      - data", content)
        self.assertIn("workflow_dispatch:", content)
        self.assertIn("git show FETCH_HEAD:servers_meta.json", content)
        self.assertNotIn("git show origin/data:", content)
        self.assertIn("python3 update_readme_dashboard.py /tmp/servers_meta.json README.md", content)

    def test_watchdog_workflow_uses_fetch_head(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/health-watchdog.yml"), encoding="utf-8") as f:
            content = f.read()
        self.assertIn("git show FETCH_HEAD:servers_meta.json", content)
        self.assertNotIn("git show origin/data:", content)
        self.assertIn("notify_telegram.py check-stale", content)

    def test_workflows_guard_main_branch_save_rollback_and_purge_removed_configs(self):
        with open(os.path.join(REPO_ROOT, ".github/workflows/update.yml"), encoding="utf-8") as f:
            update_wf = f.read()
        with open(os.path.join(REPO_ROOT, ".github/workflows/prune-dead-servers.yml"), encoding="utf-8") as f:
            prune_wf = f.read()
        with open(os.path.join(REPO_ROOT, ".github/workflows/update-readme-dashboard.yml"), encoding="utf-8") as f:
            readme_wf = f.read()

        # Publish and prune jobs must refuse to force-push production data from non-main branches
        self.assertIn("needs.collect.outputs.has_bundle == 'true' && github.ref == 'refs/heads/main'", update_wf)
        self.assertIn("if: github.ref == 'refs/heads/main'", prune_wf)

        # Both publish paths must save previous data snapshot to refs/heads/data-prev before force-pushing data
        self.assertIn("refs/heads/data-prev", update_wf)
        self.assertIn("refs/heads/data-prev", prune_wf)

        # Prune workflow must purge removed .ovpn config paths on jsDelivr, not just the 4 manifest files
        self.assertIn("current_data/servers_meta.json", prune_wf)
        self.assertIn("purge.jsdelivr.net", prune_wf)

        # README dashboard sync workflow must retry push races, and post-publish README sync must not fail data publish
        self.assertIn("for attempt in 1 2 3", readme_wf)
        self.assertNotIn("sleep 2\n          done\n          exit 1", update_wf)
        self.assertNotIn("sleep 2\n          done\n          exit 1", prune_wf)


class RollbackDataTests(unittest.TestCase):
    def test_verify_rollback_snapshot_validates_signatures_and_builds_purge_urls(self):
        import rollback_data
        key = Ed25519PrivateKey.generate()
        seed_b64 = base64.b64encode(
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        pub_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        sid = "198_51_100_10_1194_udp"
        rec = {
            "id": sid,
            "ip": "198.51.100.10",
            "port": 1194,
            "protocol": "udp",
            "country": "Japan",
            "country_code": "JP",
            "flag_emoji": "🇯🇵",
            "flag_url": "",
            "isp": "Test",
            "ping_ms": 25,
            "speed_mbps": 10.0,
            "source": "VPNGate",
            "_publishable": True,
            "username": "vpn",
            "password": "vpn",
            "config_path": f"configs/{sid}.ovpn",
            "config_url": f"{fetch_servers.CDN_BASE_URL}/configs/{sid}.ovpn",
            "e2e_verified": True,
            "_ovpn_text": "client\ndev tun\nproto udp\nremote 198.51.100.10 1194\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            snap_dir = os.path.join(tmp, "snap")
            fetch_servers.write_output_bundle([rec], snap_dir)

            # Unsigned snapshot must be rejected by rollback verifier
            with self.assertRaises(FileNotFoundError):
                rollback_data.verify_rollback_snapshot(snap_dir, min_servers=1)

            sign_manifest.sign_bundle(snap_dir, seed_b64)
            info = rollback_data.verify_rollback_snapshot(snap_dir, min_servers=1, public_key_raw=pub_pem)
            self.assertEqual(info["total_servers"], 1)
            self.assertTrue(info["signature_cryptographically_verified"])

            urls = rollback_data.build_purge_urls(snap_dir, repo="UrRaihanX/OneVpnServer", branch="data")
            self.assertIn("https://purge.jsdelivr.net/gh/UrRaihanX/OneVpnServer@data/servers_meta.json", urls)
            self.assertIn("https://purge.jsdelivr.net/gh/UrRaihanX/OneVpnServer@data/servers_meta.json.sig", urls)
            self.assertIn(f"https://purge.jsdelivr.net/gh/UrRaihanX/OneVpnServer@data/configs/{sid}.ovpn", urls)

            # Tampering with servers_meta.json after signing must fail cryptographic verification
            with open(os.path.join(snap_dir, "servers_meta.json"), "ab") as f:
                f.write(b" ")
            with self.assertRaises(ValueError):
                rollback_data.verify_rollback_snapshot(snap_dir, min_servers=1, public_key_raw=pub_pem)


class TimeBoundedE2ETests(unittest.TestCase):
    def _server(self, source: str, proto: str, idx: int):
        ip = f"198.51.100.{10 + idx}"
        sid = fetch_servers.make_server_id(ip, 1194, proto, source)
        return {
            "id": sid,
            "ip": ip,
            "port": 1194,
            "protocol": proto,
            "source": source,
            "ping_ms": 10 + idx,
            "_publishable": True,
            "_has_tls_key": False,
            "_ovpn_text": f"client\ndev tun\nproto {proto}\nremote {ip} 1194\n",
        }

    def test_vpngate_e2e_verifies_multiple_candidates_and_excludes_individual_failures(self):
        servers = [self._server("VPNGate", "tcp", i) for i in range(6)]
        failing_ips = {"198.51.100.11", "198.51.100.14"}
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_TIME_BUDGET_SECONDS", 240.0), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 12), \
             mock.patch.object(
                 fetch_servers,
                 "run_openvpn_end_to_end",
                 side_effect=lambda item: (item["ip"] not in failing_ips, "ok" if item["ip"] not in failing_ips else "AUTH_FAILED"),
             ) as attempt:
            result = fetch_servers.run_end_to_end_checks(servers)
        self.assertEqual(attempt.call_count, 6)
        self.assertEqual(len(result), 4)
        self.assertTrue(all(s["ip"] not in failing_ips for s in result))

    def test_riseup_e2e_stops_after_shared_infra_target_passes(self):
        servers = [self._server("riseup", "udp", i) for i in range(8)]
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_WORKERS", 1), \
             mock.patch.object(fetch_servers, "E2E_TIME_BUDGET_SECONDS", 240.0), \
             mock.patch.object(fetch_servers, "E2E_SHARED_INFRA_TARGET_PASSES", 3), \
             mock.patch.object(fetch_servers, "E2E_SHARED_INFRA_MAX_ATTEMPTS", 4), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", return_value=(True, "verified")) as attempt:
            result = fetch_servers.run_end_to_end_checks(servers)
        self.assertEqual(attempt.call_count, 3)
        self.assertEqual(len(result), 3)
        self.assertTrue(all(s.get("e2e_verified") for s in result))

    def test_e2e_stops_when_group_time_budget_is_exhausted(self):
        servers = [self._server("VPNGate", "tcp", i) for i in range(6)]
        clock = [100.0]

        def fake_monotonic():
            return clock[0]

        def fake_e2e(item):
            # Advance 6s per test; with 10s budget, 2 tests will run (0s, 6s) and 3rd stops at 12s.
            clock[0] += 6.0
            if item["ip"] == "198.51.100.11":
                return False, "timeout"
            return True, "verified"

        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_WORKERS", 1), \
             mock.patch.object(fetch_servers, "E2E_TIME_BUDGET_SECONDS", 10.0), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 12), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             mock.patch.object(fetch_servers.time, "monotonic", side_effect=fake_monotonic), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", side_effect=fake_e2e) as attempt:
            result = fetch_servers.run_end_to_end_checks(servers)
        self.assertEqual(attempt.call_count, 2)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "198.51.100.10")
        self.assertTrue(result[0]["e2e_verified"])

    def test_parallel_e2e_assigns_isolated_slots_and_verifies_all_servers(self):
        servers = [
            self._server("VPNGate", "tcp", i) for i in range(6)
        ] + [
            self._server("riseup", "udp", 10 + i) for i in range(4)
        ]
        seen_slots = set()
        slot_lock = fetch_servers.threading.Lock()

        def fake_parallel_e2e(item):
            slot = getattr(fetch_servers._E2E_THREAD_LOCAL, "slot_id", None)
            with slot_lock:
                seen_slots.add(slot)
            return True, f"verified on slot {slot}"

        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_WORKERS", 4), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 0), \
             mock.patch.object(fetch_servers, "E2E_SHARED_INFRA_MAX_ATTEMPTS", 0), \
             mock.patch.object(fetch_servers, "E2E_SHARED_INFRA_TARGET_PASSES", 0), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", side_effect=fake_parallel_e2e) as attempt:
            result = fetch_servers.run_end_to_end_checks(servers)

        self.assertEqual(attempt.call_count, 10)
        self.assertEqual(len(result), 10)
        self.assertTrue(all(s.get("e2e_verified") is True for s in result))
        self.assertTrue(seen_slots.issubset({0, 1, 2, 3}))
        self.assertNotIn(None, seen_slots)

    def test_e2e_fails_closed_when_openvpn_install_fails(self):
        servers = [self._server("VPNGate", "tcp", i) for i in range(6)]
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1", "GITHUB_ACTIONS": "true"}, clear=False), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=False), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             redirect_stdout(stdout):
            result = fetch_servers.run_end_to_end_checks(servers)
        self.assertEqual(result, [])
        self.assertIn("::error::", stdout.getvalue())


class PipelineOrderAuditFixTests(unittest.TestCase):
    def test_main_filters_max_ping_and_loads_history_before_e2e(self):
        candidates = [
            {
                "ovpn_text": f"client\ndev tun\nproto tcp\nremote 198.51.100.{10 + i} 1194\n",
                "country": "Japan",
                "country_code": "JP",
                "source": "VPNGate",
                "requires_auth": False,
            }
            for i in range(7)
        ]
        # Last 2 servers have RTT 950ms (> MAX_PING_MS=800) and must NEVER reach run_end_to_end_checks
        high_ping_ips = {"198.51.100.15", "198.51.100.16"}
        e2e_seen_ips = []
        e2e_seen_history = []

        def fake_health(ip, port, proto, has_tls_key=False):
            return (True, 950) if ip in high_ping_ips else (True, 45)

        def fake_run_e2e(servers, prev_history=None, untested_ids_out=None):
            e2e_seen_ips.extend(s["ip"] for s in servers)
            e2e_seen_history.append(prev_history)
            for s in servers:
                s["e2e_verified"] = True
            return servers

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "dist")
            hist_path = os.path.join(tmp, "prev_history.json")
            with open(hist_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "max_window": 48,
                        "last_updated_unix": 1000,
                        "servers": {"198_51_100_10_1194_tcp": {"h": "11111", "last_seen_unix": 1000}},
                    },
                    f,
                )

            with mock.patch.object(fetch_servers, "fetch_vpngate", return_value=candidates), \
                 mock.patch.object(fetch_servers, "fetch_riseup", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_coopvpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_autoovpn", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpnbook", return_value=[]), \
                 mock.patch.object(fetch_servers, "fetch_vpngateserver", return_value=[]), \
                 mock.patch.object(fetch_servers, "check_server_health", side_effect=fake_health), \
                 mock.patch.object(fetch_servers, "run_end_to_end_checks", side_effect=fake_run_e2e), \
                 mock.patch.object(fetch_servers, "enrich_with_geoip", return_value={}), \
                 mock.patch.object(fetch_servers, "OUTPUT_DIR", out_dir), \
                 mock.patch.object(fetch_servers, "MAX_PING_MS", 800), \
                 mock.patch.dict(os.environ, {"HISTORY_INPUT_PATH": hist_path}, clear=False):
                rc = fetch_servers.main()

            self.assertEqual(rc, 0)
            self.assertEqual(len(e2e_seen_ips), 5)
            self.assertTrue(high_ping_ips.isdisjoint(e2e_seen_ips))
            self.assertIsInstance(e2e_seen_history[0], dict)
            self.assertIn("198_51_100_10_1194_tcp", e2e_seen_history[0].get("servers", {}))

    def test_e2e_prioritizes_proven_high_uptime_servers_and_preserves_untested_history(self):
        flapping = {
            "id": "198_51_100_10_1194_tcp",
            "ip": "198.51.100.10",
            "port": 1194,
            "protocol": "tcp",
            "source": "VPNGate",
            "ping_ms": 80,
            "_publishable": True,
            "_has_tls_key": False,
            "_ovpn_text": "client\ndev tun\nproto tcp\nremote 198.51.100.10 1194\n",
        }
        proven_stable = {
            **flapping,
            "id": "198_51_100_11_1194_tcp",
            "ip": "198.51.100.11",
            "ping_ms": 140,
        }
        budget_skipped = {
            **flapping,
            "id": "198_51_100_12_1194_tcp",
            "ip": "198.51.100.12",
            "ping_ms": 160,
        }
        prev_history = {
            "max_window": 48,
            "last_updated_unix": 1000,
            "servers": {
                flapping["id"]: {"h": "1000", "last_seen_unix": 400, "last_down_unix": 1000},
                proven_stable["id"]: {"h": "1" * 20, "last_seen_unix": 1000},
                budget_skipped["id"]: {"h": "11111", "last_seen_unix": 1000},
            },
        }
        untested = set()
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_WORKERS", 1), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 1), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", return_value=(True, "verified")):
            verified = fetch_servers.run_end_to_end_checks(
                [flapping, proven_stable, budget_skipped],
                prev_history=prev_history,
                untested_ids_out=untested,
            )

        self.assertEqual([s["id"] for s in verified], [proven_stable["id"]])
        self.assertIn(budget_skipped["id"], untested)

        next_hist = fetch_servers.apply_history_and_scores(
            verified,
            prev_history,
            now_unix=2800,
            untested_ids=untested,
        )
        # Budget-skipped healthy server must keep "11111" without a fake "0" downtime bit
        self.assertEqual(next_hist["servers"][budget_skipped["id"]]["h"], "11111")

    def test_score_rebalance_prevents_us_runner_ping_from_beating_stable_fast_asian_server(self):
        us_flapping_slow = {
            "ping_ms": 45,
            "uptime_percent": 40.0,
            "uptime_checks": 20,
            "download_mbps": 5.0,
            "e2e_verified": True,
            "e2e_handshake_ms": 2000,
        }
        asia_stable_fast = {
            "ping_ms": 580,
            "uptime_percent": 100.0,
            "uptime_checks": 48,
            "download_mbps": 50.0,
            "e2e_verified": True,
            "e2e_handshake_ms": 2000,
        }
        self.assertGreater(
            fetch_servers.compute_server_score(asia_stable_fast),
            fetch_servers.compute_server_score(us_flapping_slow),
        )

    def test_sanitize_ovpn_allowlist_fallback_remote_preserves_proto_and_flag(self):
        cleaned, reason = fetch_servers._sanitize_ovpn_allowlist(
            "client\ndev tun\n",
            allow_auth_user_pass=False,
            allow_redirect_gateway=False,
            allow_pull_filter=False,
            pinned_ip="198.51.100.10",
            pinned_port=443,
            pinned_proto="tcp",
            reject_non_public_ip=False,
        )
        self.assertIsNone(reason)
        self.assertIn("remote 198.51.100.10 443 tcp", cleaned)

    def test_resolve_github_zip_urls_rejects_branch_traversal(self):
        class FakeResp:
            status_code = 200
            url = "https://api.github.com/repos/9xN/auto-ovpn"

            def json(self):
                return {"default_branch": "main/../../evil"}

        with mock.patch.object(fetch_servers.requests, "get", return_value=FakeResp()):
            urls = fetch_servers._resolve_github_zip_urls("9xN", "auto-ovpn", 10.0)
        self.assertEqual(
            urls,
            [
                "https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main",
                "https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/master",
            ],
        )

    def test_validate_output_bundle_rejects_duplicate_ids_and_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = os.path.join(tmp, "configs")
            os.makedirs(cfg_dir, exist_ok=True)
            cfg_body = b"client\ndev tun\nremote 1.2.3.4 443 tcp\n"
            cfg_sha = fetch_servers.hashlib.sha256(cfg_body).hexdigest()
            with open(os.path.join(cfg_dir, "dup.ovpn"), "wb") as f:
                f.write(cfg_body)

            srv = {
                "id": "dup_1",
                "source": "vpngate",
                "config_path": "configs/dup.ovpn",
                "config_sha256": cfg_sha,
                "e2e_verified": True,
            }
            payload = {"total_servers": 2, "servers": [srv, dict(srv)]}
            for fname in ("servers_meta.json", "servers.json"):
                with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
                    json.dump(payload, f)

            with self.assertRaisesRegex(ValueError, "Duplicate server IDs"):
                fetch_servers.validate_output_bundle(tmp, min_servers=1, require_sha256=True)

            # Distinct IDs but duplicate config_path must also fail
            srv2 = dict(srv, id="dup_2")
            payload2 = {"total_servers": 2, "servers": [srv, srv2]}
            for fname in ("servers_meta.json", "servers.json"):
                with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
                    json.dump(payload2, f)

            with self.assertRaisesRegex(ValueError, "Duplicate config_path"):
                fetch_servers.validate_output_bundle(tmp, min_servers=1, require_sha256=True)


if __name__ == "__main__":
    unittest.main()



