import datetime
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import fetch_servers
import notify_telegram


def _make_self_signed_cert_pem(days_from_now: int) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "onevpn.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=365))
        .not_valid_after(now + datetime.timedelta(days=days_from_now))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class ClientPingF1Tests(unittest.TestCase):
    def test_client_ping_supports_tcp_and_udp_methods(self):
        tcp_cfg = fetch_servers.build_client_ping_config("198.51.100.1", 443, "tcp", False)
        self.assertEqual(tcp_cfg["protocol"], "tcp")
        self.assertEqual(tcp_cfg["method"], "tcp_connect")
        self.assertEqual(tcp_cfg["port"], 443)

        udp_cfg = fetch_servers.build_client_ping_config("198.51.100.2", 1194, "udp", False)
        self.assertEqual(udp_cfg["protocol"], "udp")
        self.assertEqual(udp_cfg["method"], "openvpn_udp_reset")
        self.assertFalse(udp_cfg["has_tls_key"])

        tls_udp_cfg = fetch_servers.build_client_ping_config("198.51.100.3", 53, "udp", True)
        self.assertEqual(tls_udp_cfg["protocol"], "udp")
        self.assertEqual(tls_udp_cfg["method"], "tcp_connect_companion")
        self.assertTrue(tls_udp_cfg["has_tls_key"])

    def test_process_server_includes_client_ping_for_udp_and_tcp(self):
        for proto, expected_method in (("tcp", "tcp_connect"), ("udp", "openvpn_udp_reset")):
            item = {
                "ip": "198.51.100.5",
                "port": 1194,
                "protocol": proto,
                "country": "Japan",
                "country_code": "JP",
                "source": "VPNGate",
                "ovpn_text": f"client\ndev tun\nproto {proto}\nremote 198.51.100.5 1194\n",
            }
            with mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 35)):
                rec = fetch_servers.process_server(item)
            self.assertIsNotNone(rec)
            self.assertEqual(rec["client_ping"]["protocol"], proto)
            self.assertEqual(rec["client_ping"]["method"], expected_method)
            self.assertEqual(rec["client_ping"]["host"], "198.51.100.5")
            self.assertEqual(rec["client_ping"]["port"], 1194)


class CertExpiryAndVerifiedF4F5Tests(unittest.TestCase):
    def test_extract_ovpn_cert_expiry_finds_earliest_cert(self):
        ca_pem = _make_self_signed_cert_pem(365)
        client_pem = _make_self_signed_cert_pem(60)
        ovpn = f"client\n<ca>\n{ca_pem}</ca>\n<cert>\n{client_pem}</cert>\n"
        info = fetch_servers.extract_ovpn_cert_expiry(ovpn)
        self.assertIsNotNone(info["ca_cert_not_after_unix"])
        self.assertIsNotNone(info["client_cert_not_after_unix"])
        self.assertEqual(info["cert_not_after_unix"], info["client_cert_not_after_unix"])
        self.assertLess(info["client_cert_not_after_unix"], info["ca_cert_not_after_unix"])

    def test_process_server_drops_expired_certificate(self):
        expired_pem = _make_self_signed_cert_pem(-2)
        item = {
            "ip": "198.51.100.8",
            "port": 1194,
            "protocol": "udp",
            "country": "Test",
            "country_code": "US",
            "source": "riseup",
            "ovpn_text": f"client\n<cert>\n{expired_pem}</cert>\n",
        }
        with mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 20)) as health:
            rec = fetch_servers.process_server(item)
        self.assertIsNone(rec)
        health.assert_not_called()

    def test_e2e_sets_e2e_verified_and_last_verified_unix(self):
        s1 = {
            "id": "198_51_100_10_1194_tcp",
            "ip": "198.51.100.10",
            "port": 1194,
            "protocol": "tcp",
            "source": "VPNGate",
            "ping_ms": 20,
            "e2e_verified": False,
            "last_verified_unix": 1000,
            "_publishable": True,
            "_has_tls_key": False,
            "_ovpn_text": "client\n",
        }
        s2 = {**s1, "id": "198_51_100_11_1194_tcp", "ip": "198.51.100.11", "ping_ms": 30}
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 1), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", False), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", return_value=(True, "ok")):
            out = fetch_servers.run_end_to_end_checks([s1, s2])
        by_id = {x["id"]: x for x in out}
        self.assertTrue(by_id[s1["id"]]["e2e_verified"])
        self.assertGreater(by_id[s1["id"]]["last_verified_unix"], 1000)
        self.assertFalse(by_id[s2["id"]]["e2e_verified"])

        s1_strict = {**s1, "e2e_verified": False, "last_verified_unix": 1000}
        s2_strict = {**s2, "e2e_verified": False, "last_verified_unix": 1000}
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_TESTS_PER_GROUP", 1), \
             mock.patch.object(fetch_servers, "E2E_REQUIRE_VERIFIED", True), \
             mock.patch.object(fetch_servers, "run_openvpn_end_to_end", return_value=(True, "ok")):
            strict_out = fetch_servers.run_end_to_end_checks([s1_strict, s2_strict])
        self.assertEqual([x["id"] for x in strict_out], [s1_strict["id"]])
        self.assertTrue(strict_out[0]["e2e_verified"])


class ScoreAndUptimeHistoryF2Tests(unittest.TestCase):
    def test_rolling_uptime_history_and_scoring(self):
        prev = {
            "max_window": 4,
            "servers": {
                "srv_a": {"h": "111", "last_seen_unix": 100},
                "srv_gone": {"h": "000", "last_seen_unix": 50},
                "srv_flap": {"h": "101", "last_seen_unix": 100},
            },
        }
        live = [
            {"id": "srv_a", "ping_ms": 40, "speed_mbps": 50.0, "e2e_verified": True},
            {"id": "srv_new", "ping_ms": 600, "speed_mbps": 2.0, "e2e_verified": False},
        ]
        with mock.patch.object(fetch_servers, "HISTORY_MAX_RUNS", 4):
            nxt = fetch_servers.apply_history_and_scores(live, prev, now_unix=200)

        self.assertEqual(live[0]["uptime_percent"], 100.0)
        self.assertEqual(live[0]["uptime_checks"], 4)
        self.assertGreater(live[0]["score"], live[1]["score"])
        self.assertEqual(nxt["servers"]["srv_a"]["h"], "1111")
        self.assertEqual(nxt["servers"]["srv_flap"]["h"], "1010")
        # srv_gone has zero '1's left in window -> pruned
        self.assertNotIn("srv_gone", nxt["servers"])

    def test_write_output_bundle_writes_history_json(self):
        rec = {
            "id": "198_51_100_10_1194_udp",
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
            "username": "vpn",
            "password": "vpn",
            "config_path": "configs/198_51_100_10_1194_udp.ovpn",
            "config_url": f"{fetch_servers.CDN_BASE_URL}/configs/198_51_100_10_1194_udp.ovpn",
            "e2e_verified": True,
            "score": 90,
            "uptime_percent": 100.0,
            "uptime_checks": 5,
            "_publishable": True,
            "_ovpn_text": "client\ndev tun\nproto udp\nremote 198.51.100.10 1194\n",
        }
        hist = {"max_window": 48, "last_updated_unix": 200, "servers": {rec["id"]: {"h": "11111", "last_seen_unix": 200}}}
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "dist")
            fetch_servers.write_output_bundle([rec], out, history_state=hist)
            self.assertTrue(os.path.isfile(os.path.join(out, "history.json")))
            loaded = fetch_servers.load_uptime_history(os.path.join(out, "history.json"))
            self.assertEqual(loaded["servers"][rec["id"]]["h"], "11111")


class TelegramAlertF3Tests(unittest.TestCase):
    def test_missing_secrets_skips_cleanly(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}, clear=False), \
             redirect_stdout(out):
            rc = notify_telegram.main(["alert", "--title", "Test", "--message", "Body"])
        self.assertEqual(rc, 0)
        self.assertIn("skipping alert", out.getvalue().lower())

    def test_network_error_never_leaks_bot_token(self):
        secret_token = "123456:SUPER_SECRET_TOKEN_VALUE"
        err = io.StringIO()
        with mock.patch.object(
            notify_telegram.requests,
            "post",
            side_effect=requests.ConnectionError(f"Failed to connect to https://api.telegram.org/bot{secret_token}/sendMessage"),
        ), redirect_stderr(err):
            ok = notify_telegram.send_telegram_message("hello", secret_token, "99999")
        self.assertFalse(ok)
        self.assertNotIn(secret_token, err.getvalue())
        self.assertIn("ConnectionError", err.getvalue())

    def test_check_stale_metadata_detects_fresh_and_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, "servers_meta.json")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"last_updated_unix": 10000, "total_servers": 40}, f)

            is_stale, age_h, _ = notify_telegram.check_stale_metadata(meta_path, max_age_hours=6.0, now_unix=10000 + 3600)
            self.assertFalse(is_stale)
            self.assertEqual(age_h, 1.0)

            is_stale, age_h, msg = notify_telegram.check_stale_metadata(meta_path, max_age_hours=6.0, now_unix=10000 + 7 * 3600)
            self.assertTrue(is_stale)
            self.assertEqual(age_h, 7.0)
            self.assertIn("stale", msg.lower())

    def test_check_stale_sends_telegram_and_fails_visibly_when_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, "servers_meta.json")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"last_updated_unix": 100, "total_servers": 10}, f)

            resp = mock.Mock(status_code=200)
            out = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"TELEGRAM_BOT_TOKEN": "tok", "TELEGRAM_CHAT_ID": "123", "GITHUB_ACTIONS": "true"},
                clear=False,
            ), mock.patch.object(notify_telegram.requests, "post", return_value=resp) as post, \
               redirect_stdout(out):
                rc = notify_telegram.main(["check-stale", meta_path, "--max-age-hours", "6"])
            self.assertEqual(rc, 2)
            self.assertIn("::error::", out.getvalue())
            post.assert_called_once()

    def test_check_stale_returns_zero_without_alert_when_fresh(self):
        import time as _time
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, "servers_meta.json")
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"last_updated_unix": int(_time.time()) - 60, "total_servers": 50}, f)

            with mock.patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "tok", "TELEGRAM_CHAT_ID": "123"}, clear=False), \
                 mock.patch.object(notify_telegram.requests, "post") as post:
                rc = notify_telegram.main(["check-stale", meta_path, "--max-age-hours", "6"])
            self.assertEqual(rc, 0)
            post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
