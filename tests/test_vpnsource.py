import io
import os
import unittest
import zipfile
from unittest import mock

import fetch_servers


SAMPLE_VPNGATE_OVPN = (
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


class VpnSourceProviderTests(unittest.TestCase):
    def test_fetches_and_extracts_nested_configs_from_config_source_branch(self):
        second_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.99 1194").replace(
            "proto tcp", "proto udp"
        )
        outside_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.77 443")
        zip_bytes = _build_zip_bytes({
            "Vpn-Source-Config-Source/Configs/Japan/Japan_198.51.100.88_443_tcp.ovpn": SAMPLE_VPNGATE_OVPN,
            "Vpn-Source-Config-Source/Configs/France/France_198.51.100.99_1194_udp.ovpn": second_ovpn,
            "Vpn-Source-Config-Source/Configs/Japan/duplicate_198.51.100.88.ovpn": SAMPLE_VPNGATE_OVPN,
            "Vpn-Source-Config-Source/other/ignored.ovpn": outside_ovpn,
            "Vpn-Source-Config-Source/README.md": "# Vpn-Source\n",
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/Ryaan066/Vpn-Source/zip/refs/heads/Config-Source",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        def fake_get(url, **kwargs):
            if url == "https://codeload.github.com/Ryaan066/Vpn-Source/zip/refs/heads/Config-Source":
                return zip_resp
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(
            os.environ,
            {
                "VPNSOURCE_REPO": "Ryaan066/Vpn-Source",
                "VPNSOURCE_BRANCH": "Config-Source",
                "VPNSOURCE_SUBDIR": "Configs",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_vpnsource()

        self.assertEqual(len(result), 2)
        self.assertTrue(all(item["source"] == "vpnsource" for item in result))
        self.assertTrue(all(item["requires_auth"] for item in result))
        self.assertTrue(all(item["username"] == "vpn" and item["password"] == "vpn" for item in result))
        self.assertTrue(all(item["publishable"] for item in result))

    def test_invalid_repo_or_branch_skips_without_network_call(self):
        with mock.patch.dict(os.environ, {"VPNSOURCE_REPO": "bad-repo"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            self.assertEqual(fetch_servers.fetch_vpnsource(), [])
        mock_get.assert_not_called()

        with mock.patch.dict(
            os.environ,
            {"VPNSOURCE_REPO": "Ryaan066/Vpn-Source", "VPNSOURCE_BRANCH": "../evil"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get") as mock_get2:
            self.assertEqual(fetch_servers.fetch_vpnsource(), [])
        mock_get2.assert_not_called()

        with mock.patch.dict(
            os.environ,
            {"VPNSOURCE_REPO": "Ryaan066/Vpn-Source", "VPNSOURCE_BRANCH": "Config-Source/./bad"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get") as mock_get3:
            self.assertEqual(fetch_servers.fetch_vpnsource(), [])
        mock_get3.assert_not_called()

    def test_unlimited_and_capped_max_servers_with_empty_numeric_env_vars(self):
        second_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.99 1194")
        zip_bytes = _build_zip_bytes({
            "Vpn-Source-Config-Source/Configs/Japan/a_198.51.100.88.ovpn": SAMPLE_VPNGATE_OVPN,
            "Vpn-Source-Config-Source/Configs/Japan/b_198.51.100.99.ovpn": second_ovpn,
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/Ryaan066/Vpn-Source/zip/refs/heads/Config-Source",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        with mock.patch.dict(
            os.environ,
            {
                "VPNSOURCE_REPO": "Ryaan066/Vpn-Source",
                "VPNSOURCE_BRANCH": "Config-Source",
                "VPNSOURCE_SUBDIR": "Configs",
                "VPNSOURCE_MAX_SERVERS": "0",
                "VPNSOURCE_MAX_ARCHIVE_BYTES": "",
                "VPNSOURCE_TIMEOUT_SECONDS": "",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", return_value=zip_resp):
            result_unlimited = fetch_servers.fetch_vpnsource()

        self.assertEqual(len(result_unlimited), 2)

        with mock.patch.dict(
            os.environ,
            {
                "VPNSOURCE_REPO": "Ryaan066/Vpn-Source",
                "VPNSOURCE_BRANCH": "Config-Source",
                "VPNSOURCE_SUBDIR": "Configs",
                "VPNSOURCE_MAX_SERVERS": "1",
                "VPNSOURCE_MAX_ARCHIVE_BYTES": "",
                "VPNSOURCE_TIMEOUT_SECONDS": "",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", return_value=zip_resp):
            result = fetch_servers.fetch_vpnsource()

        self.assertEqual(len(result), 1)

    def test_dedup_prefers_official_vpngate_over_vpnsource(self):
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_VPNGATE_OVPN, "source": "vpnsource", "speed_mbps": 0.0},
            {"ovpn_text": SAMPLE_VPNGATE_OVPN, "source": "VPNGate", "speed_mbps": 15.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "VPNGate")

    def test_history_infers_vpnsource_source_from_id(self):
        self.assertEqual(
            fetch_servers._infer_source_from_id("vpnsource_198_51_100_88_443_tcp"),
            "vpnsource",
        )


if __name__ == "__main__":
    unittest.main()
