import io
import os
import unittest
import zipfile
from contextlib import redirect_stdout
from unittest import mock

import fetch_servers


SAMPLE_CERT_OVPN = (
    "client\n"
    "dev tun\n"
    "proto udp\n"
    "remote 198.51.100.77 1194\n"
    "<ca>\n-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n</ca>\n"
)

SAMPLE_SOFTETHER_OVPN = (
    "# OpenVPN 2.0 Sample Configuration File\n"
    "# for PacketiX VPN / SoftEther VPN Server\n"
    "dev tun\n"
    "proto tcp\n"
    "remote 198.51.100.88 443\n"
    "client\n"
    "#auth-user-pass\n"
    "<ca>\n-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n</ca>\n"
)


def _build_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries.items():
            zf.writestr(name, text.encode("utf-8"))
    return buf.getvalue()


class PublicVPNListProviderTests(unittest.TestCase):
    def test_skips_when_api_key_missing(self):
        with mock.patch.dict(os.environ, {"PUBLICVPNLIST_API_KEY": ""}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            result = fetch_servers.fetch_publicvpnlist()
        self.assertEqual(result, [])
        mock_get.assert_not_called()

    def test_export_snapshot_resolves_github_zip_and_cross_matches_verified_rows(self):
        export_resp = mock.Mock(
            status_code=200,
            url="https://publicvpnlist.com/exports/openvpn-latest.json",
        )
        export_resp.json.return_value = {
            "metadata": {"record_count": 2},
            "records": [
                {
                    "id": "pvl_000000000000000000000001",
                    "country_code": "HR",
                    "country_name": "Croatia (LOCAL Name: Hrvatska)",
                    "ip": "198.51.100.88",
                    "port": 443,
                    "transport": "tcp",
                    "checker_measured_throughput_mbps": 3.75,
                    "latency_ms": 115.0,
                    "source_name": "AutoOVPN",
                    "source_url": "https://github.com/9xN/auto-ovpn",
                    "config_download_url": None,
                },
            ],
        }

        gh_meta_resp = mock.Mock(
            status_code=200,
            url="https://api.github.com/repos/9xN/auto-ovpn",
        )
        gh_meta_resp.json.return_value = {"default_branch": "main"}

        unmatched_softether = SAMPLE_SOFTETHER_OVPN.replace("198.51.100.88 443", "198.51.100.99 443")
        zip_bytes = _build_zip_bytes({
            "auto-ovpn-main/configs/server_1_HR.ovpn": SAMPLE_SOFTETHER_OVPN,
            "auto-ovpn-main/configs/server_2_JP.ovpn": unmatched_softether,
            "auto-ovpn-main/README.md": "# Not an ovpn file\n",
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        seen_calls = []

        def fake_get(url, **kwargs):
            seen_calls.append((url, dict(kwargs.get("headers") or {})))
            if "openvpn-latest.json" in url:
                return export_resp
            if url == "https://api.github.com/repos/9xN/auto-ovpn":
                return gh_meta_resp
            if url == "https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main":
                return zip_resp
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(
            os.environ,
            {
                "PUBLICVPNLIST_API_KEY": "perm-pvl-secret",
                "PUBLICVPNLIST_ONLY_VERIFIED_MATCHES": "0",
                "GITHUB_TOKEN": "",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_publicvpnlist()

        self.assertEqual(len(result), 2)
        # Verified match is ranked first with enriched metadata & cleaned country name
        self.assertEqual(result[0]["country"], "Croatia")
        self.assertEqual(result[0]["country_code"], "HR")
        self.assertEqual(result[0]["speed_mbps"], 3.75)
        self.assertTrue(result[0]["requires_auth"])
        self.assertEqual(result[0]["username"], "vpn")
        self.assertEqual(result[0]["password"], "vpn")

        # Unmatched archive member gets filename country inference
        self.assertEqual(result[1]["country_code"], "JP")
        self.assertTrue(result[1]["requires_auth"])

        # PublicVPNList API key is sent ONLY to publicvpnlist.com, never to GitHub
        self.assertEqual(seen_calls[0][1].get("Authorization"), "Bearer perm-pvl-secret")
        self.assertNotIn("Authorization", seen_calls[1][1])
        self.assertNotIn("Authorization", seen_calls[2][1])

        # With PUBLICVPNLIST_ONLY_VERIFIED_MATCHES=1, only the PublicVPNList-verified match is returned
        with mock.patch.dict(
            os.environ,
            {
                "PUBLICVPNLIST_API_KEY": "perm-pvl-secret",
                "PUBLICVPNLIST_ONLY_VERIFIED_MATCHES": "1",
                "GITHUB_TOKEN": "",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            verified_only = fetch_servers.fetch_publicvpnlist()
        self.assertEqual(len(verified_only), 1)
        self.assertEqual(verified_only[0]["country_code"], "HR")

    def test_fallback_to_servers_api_and_direct_downloads_without_leaking_auth(self):
        export_503 = mock.Mock(
            status_code=503,
            url="https://publicvpnlist.com/exports/openvpn-latest.json",
        )
        page1 = mock.Mock(
            status_code=200,
            url="https://publicvpnlist.com/api/v1/servers?page=1",
        )
        page1.raise_for_status.return_value = None
        page1.json.return_value = {
            "data": [
                {
                    "id": "pvl_000000000000000000000001",
                    "country_code": "JP",
                    "country_name": "Japan",
                    "ip": "198.51.100.77",
                    "port": 1194,
                    "transport": "udp",
                    "checker_measured_throughput_mbps": 4.85,
                    "source_name": "CommunityVPN",
                    "config_download_url": "https://publicvpnlist.com/download/pvl_1.ovpn",
                },
                {
                    "id": "pvl_000000000000000000000002",
                    "country_code": "US",
                    "country_name": "United States",
                    "ip": "198.51.100.78",
                    "port": 443,
                    "transport": "tcp",
                    "speed_mbps": 6.2,
                    "source_name": "ExternalMirror",
                    "config_download_url": "https://mirror.example.org/configs/us.ovpn",
                },
            ],
            "links": {"next": None},
        }

        b1 = SAMPLE_CERT_OVPN.encode("utf-8")
        cfg1 = mock.Mock(
            status_code=200,
            url="https://publicvpnlist.com/download/pvl_1.ovpn",
            content=b1,
        )
        cfg1.iter_content.return_value = [b1]

        b2 = SAMPLE_CERT_OVPN.replace("198.51.100.77 1194", "198.51.100.78 443").encode("utf-8")
        cfg2 = mock.Mock(
            status_code=200,
            url="https://mirror.example.org/configs/us.ovpn",
            content=b2,
        )
        cfg2.iter_content.return_value = [b2]

        seen_calls = []

        def fake_get(url, **kwargs):
            seen_calls.append((url, dict(kwargs.get("headers") or {})))
            if "openvpn-latest.json" in url:
                return export_503
            if url.endswith("/servers"):
                return page1
            if "pvl_1.ovpn" in url:
                return cfg1
            if "us.ovpn" in url:
                return cfg2
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(
            os.environ,
            {"PUBLICVPNLIST_API_KEY": "secret-perm-key", "PUBLICVPNLIST_RESOLVE_GITHUB_SOURCES": "0"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_publicvpnlist()

        self.assertEqual(len(result), 2)
        self.assertEqual({r["country_code"] for r in result}, {"JP", "US"})
        self.assertFalse(result[0]["requires_auth"])
        self.assertEqual(seen_calls[1][1].get("Authorization"), "Bearer secret-perm-key")
        self.assertEqual(seen_calls[2][1].get("Authorization"), "Bearer secret-perm-key")
        self.assertNotIn("Authorization", seen_calls[3][1])

    def test_handles_401_without_leaking_key(self):
        unauth = mock.Mock(status_code=401)
        unauth.json.return_value = {
            "error": {"code": "access_expired", "message": "Expired key"}
        }
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {"PUBLICVPNLIST_API_KEY": "super-secret-xyz"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get", return_value=unauth), \
             redirect_stdout(stdout):
            result = fetch_servers.fetch_publicvpnlist()

        self.assertEqual(result, [])
        self.assertNotIn("super-secret-xyz", stdout.getvalue())
        self.assertIn("HTTP 401", stdout.getvalue())

    def test_rejects_html_and_normalizes_separate_port_directive(self):
        self.assertFalse(fetch_servers._looks_like_ovpn_config("<!DOCTYPE html><html><body>Login</body></html>"))
        separate_port = "client\ndev tun\nproto udp\nremote 198.51.100.50\nport 1194\n"
        self.assertTrue(fetch_servers._looks_like_ovpn_config(separate_port))
        norm = fetch_servers._normalize_ovpn_remote_port(separate_port)
        self.assertIn("remote 198.51.100.50 1194", norm)

    def test_dedup_prefers_vpngate_and_riseup_over_publicvpnlist(self):
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "publicvpnlist", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "riseup", "speed_mbps": 5.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "riseup")

        unique2 = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "publicvpnlist", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "VPNGate", "speed_mbps": 1.0},
        ])
        self.assertEqual(next(iter(unique2.values()))["source"], "VPNGate")

    def test_history_infers_publicvpnlist_source_from_id(self):
        self.assertEqual(
            fetch_servers._infer_source_from_id("publicvpnlist_198_51_100_77_1194_udp"),
            "publicvpnlist",
        )


if __name__ == "__main__":
    unittest.main()
