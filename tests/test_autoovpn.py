import io
import os
import unittest
import zipfile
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


class AutoOVPNProviderTests(unittest.TestCase):
    def test_fetches_and_extracts_autoovpn_zip_archive(self):
        gh_meta_resp = mock.Mock(
            status_code=200,
            url="https://api.github.com/repos/9xN/auto-ovpn",
        )
        gh_meta_resp.json.return_value = {"default_branch": "main"}

        second_ovpn = SAMPLE_SOFTETHER_OVPN.replace("198.51.100.88 443", "198.51.100.99 443")
        zip_bytes = _build_zip_bytes({
            "auto-ovpn-main/configs/server_0_JP.ovpn": SAMPLE_SOFTETHER_OVPN,
            "auto-ovpn-main/configs/server_1_KR.ovpn": second_ovpn,
            "auto-ovpn-main/configs/duplicate_JP.ovpn": SAMPLE_SOFTETHER_OVPN,
            "auto-ovpn-main/README.md": "# Not an ovpn file\n",
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        def fake_get(url, **kwargs):
            if url == "https://api.github.com/repos/9xN/auto-ovpn":
                return gh_meta_resp
            if url == "https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main":
                return zip_resp
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(os.environ, {"AUTOOVPN_REPO": "9xN/auto-ovpn", "GITHUB_TOKEN": ""}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_autoovpn()

        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["source"], "autoovpn")
        self.assertEqual(result[0]["country_code"], "JP")
        self.assertTrue(result[0]["requires_auth"])
        self.assertEqual(result[0]["username"], "vpn")
        self.assertEqual(result[0]["password"], "vpn")
        self.assertEqual(result[1]["country_code"], "KR")

    def test_invalid_repo_spec_skips_without_network_call(self):
        with mock.patch.dict(os.environ, {"AUTOOVPN_REPO": "not-a-valid-repo"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            result = fetch_servers.fetch_autoovpn()
        self.assertEqual(result, [])
        mock_get.assert_not_called()

    def test_rejects_html_and_normalizes_separate_port_directive(self):
        self.assertFalse(fetch_servers._looks_like_ovpn_config("<!DOCTYPE html><html><body>Login</body></html>"))
        separate_port = "client\ndev tun\nproto udp\nremote 198.51.100.50\nport 1194\n"
        self.assertTrue(fetch_servers._looks_like_ovpn_config(separate_port))
        norm = fetch_servers._normalize_ovpn_remote_port(separate_port)
        self.assertIn("remote 198.51.100.50 1194", norm)

    def test_dedup_prefers_vpngate_and_riseup_over_autoovpn(self):
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "autoovpn", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "riseup", "speed_mbps": 5.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "riseup")

        unique2 = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "autoovpn", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_CERT_OVPN, "source": "VPNGate", "speed_mbps": 1.0},
        ])
        self.assertEqual(next(iter(unique2.values()))["source"], "VPNGate")

    def test_history_infers_autoovpn_source_from_id(self):
        self.assertEqual(
            fetch_servers._infer_source_from_id("autoovpn_198_51_100_77_1194_udp"),
            "autoovpn",
        )

    def test_natural_sort_preserves_top_scored_order_and_cert_only_auth_is_false(self):
        gh_meta_resp = mock.Mock(
            status_code=200,
            url="https://api.github.com/repos/9xN/auto-ovpn",
        )
        gh_meta_resp.json.return_value = {"default_branch": "main"}

        ovpn_10 = SAMPLE_SOFTETHER_OVPN.replace("198.51.100.88 443", "198.51.100.10 443")
        ovpn_2 = SAMPLE_CERT_OVPN.replace("198.51.100.77 1194", "198.51.100.2 1194")
        zip_bytes = _build_zip_bytes({
            "auto-ovpn-main/configs/server_10_KR.ovpn": ovpn_10,
            "auto-ovpn-main/configs/server_2_JP.ovpn": ovpn_2,
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/9xN/auto-ovpn/zip/refs/heads/main",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        def fake_get(url, **kwargs):
            return gh_meta_resp if "api.github.com" in url else zip_resp

        with mock.patch.dict(os.environ, {"AUTOOVPN_REPO": "9xN/auto-ovpn", "GITHUB_TOKEN": ""}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_autoovpn()

        self.assertEqual([r["country_code"] for r in result], ["JP", "KR"])
        self.assertFalse(result[0]["requires_auth"])
        self.assertTrue(result[1]["requires_auth"])

    def test_apply_geo_preserves_valid_country_code_when_geoip_code_missing(self):
        srv = {"country": "Japan", "country_code": "JP", "continent": "Asia", "continent_code": "AS"}
        fetch_servers.apply_geo(srv, {"country": "Japan", "countryCode": ""})
        self.assertEqual(srv["country_code"], "JP")

    def test_geoip_single_ip_circuit_breaker_cascades_to_https(self):
        servers = [
            {"ip": f"93.184.216.{10 + i}", "country": "Unknown", "country_code": "XX", "geo_ok": False}
            for i in range(6)
        ]
        https_row = {
            "status": "success",
            "country": "United States",
            "countryCode": "US",
            "continent": "North America",
            "continentCode": "NA",
            "_geo_source": "ipwho.is",
        }
        with mock.patch.object(fetch_servers, "post_geo_batch", return_value=(None, {})), \
             mock.patch.object(fetch_servers, "fetch_ipapi_single", return_value=(None, {})) as single_mock, \
             mock.patch.object(fetch_servers, "fetch_https_geo_single", return_value=https_row) as https_mock, \
             mock.patch.object(fetch_servers, "GEO_SINGLE_MIN_INTERVAL", 0.0), \
             mock.patch.object(fetch_servers, "GEO_MIN_INTERVAL", 0.0):
            fetch_servers.enrich_with_geoip(servers, geo_cache={}, now_unix=1_700_000_000, provider="ip-api")

        self.assertEqual(single_mock.call_count, 2)
        self.assertEqual(https_mock.call_count, 6)
        self.assertTrue(all(s["geo_ok"] and s["country_code"] == "US" for s in servers))


if __name__ == "__main__":
    unittest.main()
