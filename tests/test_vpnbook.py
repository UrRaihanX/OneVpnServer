"""Unit tests for the VPNBook OpenVPN provider integration."""

import os
import unittest
from unittest import mock

import fetch_servers


SAMPLE_VPNBOOK_PAGE_RSC = (
    '<html><body>'
    '<script>self.__next_f.push([1,"6:[\\"servers\\":'
    '[{\\"id\\":\\"us16\\",\\"name\\":\\"US Server 1\\",\\"hostname\\":\\"us16.vpnbook.com\\",'
    '\\"ipAddress\\":\\"198.51.100.16\\",\\"countryCode\\":\\"US\\",\\"countryName\\":\\"United States\\"},'
    '{\\"id\\":\\"uk205\\",\\"name\\":\\"UK Server 1\\",\\"hostname\\":\\"uk205.vpnbook.com\\",'
    '\\"ipAddress\\":\\"198.51.100.205\\",\\"countryCode\\":\\"UK\\",\\"countryName\\":\\"United Kingdom\\"}]'
    '"])</script>'
    '<script type="application/ld+json">'
    '{"@type":"FAQPage","mainEntity":[{"@type":"Question","name":"What is the VPNBook username and password?",'
    '"acceptedAnswer":{"@type":"Answer","text":"Username: vpnbook. Password: s3cr3t9. '
    'The same login works on every OpenVPN and PPTP server."}}]}'
    '</script>'
    '</body></html>'
)

SAMPLE_VPNBOOK_OVPN_TCP443 = (
    "client\n"
    "dev tun1\n"
    "proto tcp\n"
    "remote 198.51.100.16 443\n"
    "resolv-retry infinite\n"
    "nobind\n"
    "persist-key\n"
    "persist-tun\n"
    "auth-user-pass\n"
    "verb 3\n"
    "cipher AES-256-GCM\n"
    "auth SHA256\n"
    "data-ciphers AES-256-GCM:AES-128-GCM\n"
    "fast-io\n"
    "pull\n"
    "route-delay 2\n"
    "redirect-gateway\n"
    "<ca>\n-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n</ca>\n"
    "<cert>\n-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n</cert>\n"
    "<key>\n-----BEGIN PRIVATE KEY-----\nFAKEKEY\n-----END PRIVATE KEY-----\n</key>\n"
)

SAMPLE_VPNBOOK_OVPN_UDP53 = SAMPLE_VPNBOOK_OVPN_TCP443.replace(
    "dev tun1\nproto tcp\nremote 198.51.100.16 443",
    "dev tun0\nproto udp\nremote 198.51.100.16 53",
)

SAMPLE_VPNBOOK_OVPN_UK_TCP443 = SAMPLE_VPNBOOK_OVPN_TCP443.replace(
    "remote 198.51.100.16 443",
    "remote 198.51.100.205 443",
)


def _mock_stream_response(url: str, body: str, status_code: int = 200):
    payload = body.encode("utf-8")
    resp = mock.Mock(status_code=status_code, url=url, content=payload, text=body)
    resp.iter_content.return_value = [payload]
    return resp


class VPNBookProviderTests(unittest.TestCase):
    def test_extracts_credentials_from_faq_rsc_and_html_fallbacks(self):
        # 1. JSON-LD / FAQ format
        self.assertEqual(
            fetch_servers._extract_vpnbook_credentials(SAMPLE_VPNBOOK_PAGE_RSC),
            ("vpnbook", "s3cr3t9"),
        )

        # 2. RSC credential card format (no FAQ text)
        rsc_only = (
            '\\"children\\":\\"Username\\"}],\\"code\\",{\\"children\\":\\"vpnbook\\"}'
            '\\"children\\":\\"Password\\"}],\\"code\\",{\\"children\\":\\"abc7xyz\\"}'
        )
        self.assertEqual(
            fetch_servers._extract_vpnbook_credentials(rsc_only),
            ("vpnbook", "abc7xyz"),
        )

        # 3. Rendered HTML fallback
        html_only = (
            "<div><span>Username</span><code>vpnbook</code></div>"
            "<div><span>Password</span><code>pw12345</code></div>"
        )
        self.assertEqual(
            fetch_servers._extract_vpnbook_credentials(html_only),
            ("vpnbook", "pw12345"),
        )

        # 4. Missing credentials returns (None, None)
        self.assertEqual(fetch_servers._extract_vpnbook_credentials("<html>no creds</html>"), (None, None))

    def test_extracts_servers_from_rsc_and_hostname_fallback(self):
        servers = fetch_servers._extract_vpnbook_servers(SAMPLE_VPNBOOK_PAGE_RSC)
        self.assertEqual(len(servers), 2)
        self.assertEqual(servers[0]["hostname"], "us16.vpnbook.com")
        self.assertEqual(servers[0]["ip"], "198.51.100.16")
        self.assertEqual(servers[0]["country_code"], "US")
        self.assertEqual(servers[0]["country"], "United States")
        # UK normalized to GB
        self.assertEqual(servers[1]["hostname"], "uk205.vpnbook.com")
        self.assertEqual(servers[1]["country_code"], "GB")

        # Hostname-only fallback when RSC JSON is absent
        fallback_html = "<p>Use de20.vpnbook.com, uk68.vpnbook.com, and de20.vpnbook.com</p>"
        fb_servers = fetch_servers._extract_vpnbook_servers(fallback_html)
        self.assertEqual([s["hostname"] for s in fb_servers], ["de20.vpnbook.com", "uk68.vpnbook.com"])
        self.assertEqual([s["country_code"] for s in fb_servers], ["DE", "GB"])

    def test_fetch_vpnbook_downloads_profiles_with_live_credentials_and_dedups(self):
        def fake_get(url, **kwargs):
            if url == "https://www.vpnbook.com/freevpn/openvpn":
                return _mock_stream_response(url, SAMPLE_VPNBOOK_PAGE_RSC)
            if "hostname=us16.vpnbook.com" in url and "protocol=tcp443" in url:
                return _mock_stream_response(url, SAMPLE_VPNBOOK_OVPN_TCP443)
            if "hostname=us16.vpnbook.com" in url and "protocol=udp53" in url:
                return _mock_stream_response(url, SAMPLE_VPNBOOK_OVPN_UDP53)
            if "hostname=uk205.vpnbook.com" in url and "protocol=tcp443" in url:
                return _mock_stream_response(url, SAMPLE_VPNBOOK_OVPN_UK_TCP443)
            if "hostname=uk205.vpnbook.com" in url and "protocol=udp53" in url:
                # Simulate an HTML error page for one endpoint — must be skipped cleanly
                return _mock_stream_response(url, "<!DOCTYPE html><html><body>Rate limited</body></html>")
            raise AssertionError(f"Unexpected URL: {url}")

        with mock.patch.dict(
            os.environ,
            {"VPNBOOK_PROTOCOLS": "tcp443,udp53", "VPNBOOK_MAX_WORKERS": "2"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            result = fetch_servers.fetch_vpnbook()

        self.assertEqual(len(result), 3)
        for item in result:
            self.assertEqual(item["source"], "vpnbook")
            self.assertTrue(item["requires_auth"])
            self.assertTrue(item["publishable"])
            self.assertEqual(item["username"], "vpnbook")
            self.assertEqual(item["password"], "s3cr3t9")

        countries = {item["country_code"] for item in result}
        self.assertEqual(countries, {"US", "GB"})

    def test_fetch_vpnbook_fails_closed_when_password_missing(self):
        page_without_pw = SAMPLE_VPNBOOK_PAGE_RSC.replace("Username: vpnbook. Password: s3cr3t9.", "No password here.")
        with mock.patch.object(
            fetch_servers.requests,
            "get",
            return_value=_mock_stream_response("https://www.vpnbook.com/freevpn/openvpn", page_without_pw),
        ) as mock_get:
            result = fetch_servers.fetch_vpnbook()
        self.assertEqual(result, [])
        mock_get.assert_called_once()

    def test_fetch_vpnbook_rejects_unsafe_non_https_or_redirect(self):
        with mock.patch.dict(os.environ, {"VPNBOOK_PAGE_URL": "http://www.vpnbook.com/freevpn/openvpn"}, clear=False), \
             mock.patch.object(fetch_servers.requests, "get") as mock_get:
            self.assertEqual(fetch_servers.fetch_vpnbook(), [])
        mock_get.assert_not_called()

        redirected = _mock_stream_response("http://169.254.169.254/latest/meta-data/", SAMPLE_VPNBOOK_PAGE_RSC)
        with mock.patch.object(fetch_servers.requests, "get", return_value=redirected):
            self.assertEqual(fetch_servers.fetch_vpnbook(), [])

    def test_vpnbook_profile_patches_and_builds_safe_e2e_profile(self):
        public_profile = SAMPLE_VPNBOOK_OVPN_TCP443.replace("198.51.100.16", "93.184.216.34")
        patched = fetch_servers.patch_ovpn_config(public_profile, requires_auth=True)
        self.assertIn("auth-user-pass", patched)
        self.assertIn("remote 93.184.216.34 443", patched)
        self.assertIn("<ca>", patched)
        self.assertIn("<cert>", patched)
        self.assertIn("<key>", patched)
        leaks = fetch_servers.inspect_profile_leak_protection(patched)
        self.assertTrue(leaks["dns_leak_protected"])
        self.assertTrue(leaks["ipv6_leak_protected"])

        safe_profile, err = fetch_servers.make_safe_test_profile(
            patched,
            pinned_ip="93.184.216.34",
            pinned_port=443,
            pinned_proto="tcp",
        )
        self.assertIsNone(err)
        self.assertIn("remote 93.184.216.34 443 tcp", safe_profile)
        self.assertIn("route-nopull", safe_profile)
        self.assertNotIn("auth-user-pass", safe_profile)

    def test_vpnbook_registered_in_config_history_and_dedup_priority(self):
        self.assertIn("vpnbook", fetch_servers.APPROVED_SOURCES)
        self.assertEqual(
            fetch_servers._infer_source_from_id("vpnbook_198_51_100_16_443_tcp"),
            "vpnbook",
        )
        unique = fetch_servers.deduplicate_candidates([
            {"ovpn_text": SAMPLE_VPNBOOK_OVPN_TCP443, "source": "vpnbook", "speed_mbps": 50.0},
            {"ovpn_text": SAMPLE_VPNBOOK_OVPN_TCP443, "source": "VPNGate", "speed_mbps": 1.0},
        ])
        self.assertEqual(next(iter(unique.values()))["source"], "VPNGate")

    def test_fetch_vpnbook_retries_transient_503_responses(self):
        attempts = {"us16": 0}

        def fake_get(url, **kwargs):
            if url == "https://www.vpnbook.com/freevpn/openvpn":
                return _mock_stream_response(url, SAMPLE_VPNBOOK_PAGE_RSC)
            if "hostname=us16.vpnbook.com" in url:
                attempts["us16"] += 1
                if attempts["us16"] == 1:
                    return _mock_stream_response(url, "503 Service Temporarily Unavailable", status_code=503)
                return _mock_stream_response(url, SAMPLE_VPNBOOK_OVPN_TCP443)
            return _mock_stream_response(url, SAMPLE_VPNBOOK_OVPN_UK_TCP443)

        with mock.patch.dict(
            os.environ,
            {"VPNBOOK_PROTOCOLS": "tcp443", "VPNBOOK_MAX_WORKERS": "1"},
            clear=False,
        ), mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get), \
             mock.patch.object(fetch_servers.time, "sleep") as sleep_mock:
            result = fetch_servers.fetch_vpnbook()

        self.assertEqual(len(result), 2)
        self.assertEqual(attempts["us16"], 2)
        sleep_mock.assert_called_once()

    def test_e2e_fatal_error_helper_ignores_push_options_warnings(self):
        benign_push_log = (
            "2026-12-30 09:31:00 PUSH: Received control message: 'PUSH_REPLY,block-outside-dns'\n"
            "2026-12-30 09:31:00 Options error: option 'redirect-gateway' cannot be used in this context ([PUSH-OPTIONS])\n"
            "2026-12-30 09:31:00 Options error: Unrecognized option or missing or extra parameter(s) in [PUSH-OPTIONS]:4: block-outside-dns (2.6.19)\n"
        )
        self.assertFalse(fetch_servers._has_fatal_openvpn_error(benign_push_log))

        fatal_config_log = "2026-12-30 09:31:00 Options error: Unrecognized option or missing or extra parameter(s) in test.ovpn:12: bad-opt\n"
        self.assertTrue(fetch_servers._has_fatal_openvpn_error(fatal_config_log))
        self.assertTrue(fetch_servers._has_fatal_openvpn_error("2026-12-30 09:31:00 AUTH: Received control message: AUTH_FAILED\n"))


if __name__ == "__main__":
    unittest.main()
