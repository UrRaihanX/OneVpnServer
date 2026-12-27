import io
import os
import unittest
from contextlib import redirect_stdout
from unittest import mock

import fetch_servers


SAMPLE_OVPN = (
    "client\n"
    "dev tun\n"
    "proto udp\n"
    "remote 198.51.100.77 1194\n"
    "<ca>\n-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n</ca>\n"
)


class PublicVPNListProviderTests(unittest.TestCase):
    def test_skips_when_api_key_missing(self):
        with mock.patch.dict(os.environ, {"PUBLICVPNLIST_API_KEY": ""}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            result = fetch_servers.fetch_publicvpnlist()
        self.assertEqual(result, [])
        mock_get.assert_not_called()

    def test_fetches_paginated_records_and_downloads_ovpn_safely(self):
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
                {
                    "id": "pvl_000000000000000000000003",
                    "country_code": "DE",
                    "country_name": "Germany",
                    "ip": "198.51.100.79",
                    "port": 1194,
                    "transport": "udp",
                    "config_download_url": None,
                },
            ],
            "links": {"next": None},
        }

        cfg1 = mock.Mock(
            status_code=200,
            url="https://publicvpnlist.com/download/pvl_1.ovpn",
            text=SAMPLE_OVPN,
        )
        cfg2 = mock.Mock(
            status_code=200,
            url="https://mirror.example.org/configs/us.ovpn",
            text=SAMPLE_OVPN.replace("198.51.100.77 1194", "198.51.100.78 443"),
        )

        seen_calls = []

        def fake_get(url, **kwargs):
            seen_calls.append((url, kwargs.get("headers", {})))
            if url.endswith("/servers"):
                return page1
            if "pvl_1.ovpn" in url:
                return cfg1
            if "us.ovpn" in url:
                return cfg2
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(os.environ, {"PUBLICVPNLIST_API_KEY": "secret-perm-key"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_publicvpnlist()

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["source"], "publicvpnlist")
        self.assertEqual(result[0]["country_code"], "JP")
        self.assertEqual(result[0]["speed_mbps"], 4.85)
        self.assertEqual(result[1]["country_code"], "US")
        self.assertEqual(result[1]["speed_mbps"], 6.2)

        # Verify Bearer token is sent to publicvpnlist.com but NEVER leaked to third-party hosts
        self.assertEqual(seen_calls[0][1].get("Authorization"), "Bearer secret-perm-key")
        self.assertEqual(seen_calls[1][1].get("Authorization"), "Bearer secret-perm-key")
        self.assertNotIn("Authorization", seen_calls[2][1])

    def test_rejects_html_and_handles_401_without_leaking_key(self):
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

    def test_rejects_html_config_body(self):
        self.assertFalse(fetch_servers._looks_like_ovpn_config("<!DOCTYPE html><html><body>Login</body></html>"))
        self.assertTrue(fetch_servers._looks_like_ovpn_config(SAMPLE_OVPN))

    def test_dedup_prefers_vpngate_and_riseup_over_publicvpnlist(self):
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_OVPN, "source": "publicvpnlist", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_OVPN, "source": "riseup", "speed_mbps": 5.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "riseup")

        unique2 = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_OVPN, "source": "publicvpnlist", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_OVPN, "source": "VPNGate", "speed_mbps": 1.0},
        ])
        self.assertEqual(next(iter(unique2.values()))["source"], "VPNGate")

    def test_history_infers_publicvpnlist_source_from_id(self):
        self.assertEqual(
            fetch_servers._infer_source_from_id("publicvpnlist_198_51_100_77_1194_udp"),
            "publicvpnlist",
        )


if __name__ == "__main__":
    unittest.main()
