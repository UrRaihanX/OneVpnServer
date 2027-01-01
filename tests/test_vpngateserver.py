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


class VPNGateServerProviderTests(unittest.TestCase):
    def test_fetches_and_extracts_only_ovpn_subdir_from_configs_ovpn_branch(self):
        second_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.99 1194").replace(
            "proto tcp", "proto udp"
        )
        outside_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.77 443")
        zip_bytes = _build_zip_bytes({
            "VPNGate-Server-configs-ovpn/ovpn/public-vpn-114_198.51.100.88.ovpn": SAMPLE_VPNGATE_OVPN,
            "VPNGate-Server-configs-ovpn/ovpn/public-vpn-121_198.51.100.99.ovpn": second_ovpn,
            "VPNGate-Server-configs-ovpn/ovpn/duplicate_198.51.100.88.ovpn": SAMPLE_VPNGATE_OVPN,
            "VPNGate-Server-configs-ovpn/other/ignored.ovpn": outside_ovpn,
            "VPNGate-Server-configs-ovpn/README.md": "# VPNGate-Server\n",
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/Ryaan066/VPNGate-Server/zip/refs/heads/configs/ovpn",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        def fake_get(url, **kwargs):
            if url == "https://codeload.github.com/Ryaan066/VPNGate-Server/zip/refs/heads/configs/ovpn":
                return zip_resp
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(
            os.environ,
            {
                "VPNGATESERVER_REPO": "Ryaan066/VPNGate-Server",
                "VPNGATESERVER_BRANCH": "configs/ovpn",
                "VPNGATESERVER_SUBDIR": "ovpn",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_vpngateserver()

        self.assertEqual(len(result), 2)
        self.assertTrue(all(item["source"] == "vpngateserver" for item in result))
        self.assertTrue(all(item["requires_auth"] for item in result))
        self.assertTrue(all(item["username"] == "vpn" and item["password"] == "vpn" for item in result))
        self.assertTrue(all(item["publishable"] for item in result))

    def test_invalid_repo_or_branch_skips_without_network_call(self):
        with mock.patch.dict(os.environ, {"VPNGATESERVER_REPO": "bad-repo"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            self.assertEqual(fetch_servers.fetch_vpngateserver(), [])
        mock_get.assert_not_called()

        with mock.patch.dict(
            os.environ,
            {"VPNGATESERVER_REPO": "Ryaan066/VPNGate-Server", "VPNGATESERVER_BRANCH": "../evil"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get") as mock_get2:
            self.assertEqual(fetch_servers.fetch_vpngateserver(), [])
        mock_get2.assert_not_called()

        with mock.patch.dict(
            os.environ,
            {"VPNGATESERVER_REPO": "Ryaan066/VPNGate-Server", "VPNGATESERVER_BRANCH": "configs/./ovpn"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get") as mock_get3:
            self.assertEqual(fetch_servers.fetch_vpngateserver(), [])
        mock_get3.assert_not_called()

    def test_empty_numeric_env_vars_fall_back_and_max_servers_caps_output(self):
        second_ovpn = SAMPLE_VPNGATE_OVPN.replace("198.51.100.88 443", "198.51.100.99 1194")
        zip_bytes = _build_zip_bytes({
            "VPNGate-Server-configs-ovpn/ovpn/a_198.51.100.88.ovpn": SAMPLE_VPNGATE_OVPN,
            "VPNGate-Server-configs-ovpn/ovpn/b_198.51.100.99.ovpn": second_ovpn,
        })
        zip_resp = mock.Mock(
            status_code=200,
            url="https://codeload.github.com/Ryaan066/VPNGate-Server/zip/refs/heads/configs/ovpn",
            content=zip_bytes,
        )
        zip_resp.iter_content.return_value = [zip_bytes]

        with mock.patch.dict(
            os.environ,
            {
                "VPNGATESERVER_REPO": "Ryaan066/VPNGate-Server",
                "VPNGATESERVER_BRANCH": "configs/ovpn",
                "VPNGATESERVER_SUBDIR": "ovpn",
                "VPNGATESERVER_MAX_SERVERS": "1",
                "VPNGATESERVER_MAX_ARCHIVE_BYTES": "",
                "VPNGATESERVER_TIMEOUT_SECONDS": "",
            },
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", return_value=zip_resp):
            result = fetch_servers.fetch_vpngateserver()

        self.assertEqual(len(result), 1)

    def test_dedup_prefers_official_vpngate_over_vpngateserver(self):
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_VPNGATE_OVPN, "source": "vpngateserver", "speed_mbps": 0.0},
            {"ovpn_text": SAMPLE_VPNGATE_OVPN, "source": "VPNGate", "speed_mbps": 15.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "VPNGate")

    def test_history_infers_vpngateserver_source_from_id(self):
        self.assertEqual(
            fetch_servers._infer_source_from_id("vpngateserver_198_51_100_88_443_tcp"),
            "vpngateserver",
        )


if __name__ == "__main__":
    unittest.main()
