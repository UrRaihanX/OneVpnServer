"""Unit tests for the CoopVPN (LEAP v5 / Menshen) provider integration."""

import unittest
from unittest import mock

import fetch_servers


SAMPLE_CERT_BUNDLE = """<key>
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIKFakeKeyBytesForUnitTestOnly0000000000000000
-----END PRIVATE KEY-----
</key>
<cert>
-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAClientCertFakeData==
-----END CERTIFICATE-----
</cert>
<ca>
-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEACoopRootCaFakeData==
-----END CERTIFICATE-----
</ca>
"""


def _mock_json_response(url: str, payload):
    resp = mock.Mock(url=url)
    resp.raise_for_status.return_value = None
    resp.json.return_value = payload
    return resp


def _mock_text_response(url: str, text: str):
    resp = mock.Mock(url=url, text=text)
    resp.raise_for_status.return_value = None
    return resp


class CoopVpnProviderTests(unittest.TestCase):
    def test_fetch_coopvpn_parses_leap_v5_menshen_and_prefers_1194(self):
        provider_resp = _mock_json_response(
            "https://beta.coopvpn.net/provider.json",
            {
                "api_uri": "https://beta.coopvpn.net",
                "api_version": "5",
                "api_versions": ["5"],
                "ca_cert_uri": "",
                "domain": "beta.coopvpn.net",
                "services": ["openvpn"],
            },
        )
        service_resp = _mock_json_response(
            "https://beta.coopvpn.net/api/5/service",
            {
                "locations": {
                    "amsterdam": {
                        "country_code": "NL",
                        "display_name": "Amsterdam",
                        "healthy": True,
                    },
                    "paris": {
                        "country_code": "FR",
                        "display_name": "Paris",
                        "healthy": True,
                    },
                },
                "openvpn_configuration": {
                    "auth": "SHA512",
                    "cipher": "AES-256-GCM",
                    "data-ciphers": "AES-256-GCM",
                    "dev": "tun",
                    "float": "",
                    "keepalive": "10 30",
                    "key-direction": "1",
                    "nobind": True,
                    "persist-key": True,
                    "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
                    "tls-version-min": "1.2",
                },
            },
        )
        gateways_resp = _mock_json_response(
            "https://beta.coopvpn.net/api/5/gateways",
            [
                # Unordered ports for Amsterdam UDP & TCP: should pick 1194
                {"healthy": True, "overloaded": False, "ip_addr": "198.51.100.10", "location": "amsterdam", "port": 8081, "transport": "udp", "type": "openvpn"},
                {"healthy": True, "overloaded": False, "ip_addr": "198.51.100.10", "location": "amsterdam", "port": 1194, "transport": "udp", "type": "openvpn"},
                {"healthy": True, "overloaded": False, "ip_addr": "198.51.100.10", "location": "amsterdam", "port": 80, "transport": "tcp", "type": "openvpn"},
                {"healthy": True, "overloaded": False, "ip_addr": "198.51.100.10", "location": "amsterdam", "port": 1194, "transport": "tcp", "type": "openvpn"},
                # Unhealthy and overloaded gateways must be excluded
                {"healthy": False, "overloaded": False, "ip_addr": "198.51.100.11", "location": "paris", "port": 1194, "transport": "udp", "type": "openvpn"},
                {"healthy": True, "overloaded": True, "ip_addr": "198.51.100.12", "location": "paris", "port": 1194, "transport": "tcp", "type": "openvpn"},
                # Non-OpenVPN transport (e.g. obfs4) must be excluded
                {"healthy": True, "overloaded": False, "ip_addr": "198.51.100.13", "location": "paris", "port": 443, "transport": "tcp", "type": "obfs4"},
            ],
        )
        cert_resp = _mock_text_response(
            "https://beta.coopvpn.net/api/5/openvpn/cert",
            SAMPLE_CERT_BUNDLE,
        )

        with mock.patch.object(
            fetch_servers.requests,
            "get",
            side_effect=[provider_resp, service_resp, gateways_resp, cert_resp],
        ) as get_mock:
            candidates = fetch_servers.fetch_coopvpn()

        self.assertEqual(get_mock.call_count, 4)
        self.assertEqual(len(candidates), 2)
        by_proto = {
            ("tcp" if "proto tcp-client" in c["ovpn_text"] else "udp"): c
            for c in candidates
        }
        self.assertEqual(set(by_proto.keys()), {"tcp", "udp"})

        for proto, item in by_proto.items():
            self.assertEqual(item["source"], "coopvpn")
            self.assertEqual(item["country"], "Amsterdam")
            self.assertEqual(item["country_code"], "NL")
            self.assertFalse(item["requires_auth"])
            self.assertTrue(item["publishable"])
            ovpn = item["ovpn_text"]
            self.assertIn("remote 198.51.100.10 1194", ovpn)
            self.assertIn("<ca>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEACoopRootCaFakeData==", ovpn)
            self.assertIn("<cert>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAClientCertFakeData==", ovpn)
            self.assertIn("<key>\n-----BEGIN PRIVATE KEY-----", ovpn)
            self.assertIn("float", ovpn)
            self.assertIn("tls-version-min 1.2", ovpn)
            self.assertNotIn("key-direction", ovpn)
            if proto == "udp":
                self.assertIn("mssfix 1300", ovpn)
            else:
                self.assertNotIn("mssfix", ovpn)

            # Ensure patched config passes allowlist sanitizer cleanly
            patched = fetch_servers.patch_ovpn_config(ovpn, False)
            self.assertIn("remote 198.51.100.10 1194", patched)
            if proto == "udp":
                self.assertIn("mssfix 1300", patched)
            else:
                self.assertNotIn("mssfix", patched)
            self.assertIn("<ca>", patched)
            self.assertIn("<cert>", patched)
            self.assertIn("<key>", patched)
            leaks = fetch_servers.inspect_profile_leak_protection(patched)
            self.assertTrue(leaks["dns_leak_protected"])
            self.assertTrue(leaks["ipv6_leak_protected"])

    def test_fetch_coopvpn_rejects_unsafe_redirect(self):
        provider_resp = _mock_json_response(
            "https://beta.coopvpn.net/provider.json",
            {
                "api_uri": "https://beta.coopvpn.net",
                "api_version": "5",
                "ca_cert_uri": "",
            },
        )
        bad_redirect = _mock_json_response("http://169.254.169.254/latest/meta-data/", {})
        with mock.patch.object(
            fetch_servers.requests,
            "get",
            side_effect=[provider_resp, bad_redirect],
        ):
            self.assertEqual(fetch_servers.fetch_coopvpn(), [])

    def test_coopvpn_registered_in_config_and_history_inference(self):
        self.assertIn("coopvpn", fetch_servers.APPROVED_SOURCES)
        self.assertIn("coopvpn", fetch_servers.SHARED_INFRA_SOURCES)
        self.assertEqual(
            fetch_servers._infer_source_from_id("coopvpn_198_51_100_10_1194_udp"),
            "coopvpn",
        )

    def test_fetch_leap_v5_missing_inline_ca_falls_back_to_ca_cert_uri(self):
        provider_resp = _mock_json_response(
            "https://beta.coopvpn.net/provider.json",
            {
                "api_uri": "https://beta.coopvpn.net",
                "api_version": "5",
                "ca_cert_uri": "https://beta.coopvpn.net/ca.crt",
            },
        )
        service_resp = _mock_json_response(
            "https://beta.coopvpn.net/api/5/service",
            {"locations": {"paris": {"country_code": "FR", "display_name": "Paris"}}, "openvpn_configuration": {}},
        )
        gateways_resp = _mock_json_response(
            "https://beta.coopvpn.net/api/5/gateways",
            [{"healthy": True, "overloaded": False, "ip_addr": "198.51.100.20", "location": "paris", "port": 1194, "transport": "tcp", "type": "openvpn"}],
        )
        cert_without_ca = """<key>
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIKFakeKeyBytesForUnitTestOnly0000000000000000
-----END PRIVATE KEY-----
</key>
<cert>
-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAClientOnlyCertData==
-----END CERTIFICATE-----
</cert>
"""
        cert_resp = _mock_text_response("https://beta.coopvpn.net/api/5/openvpn/cert", cert_without_ca)
        ca_resp = _mock_text_response(
            "https://beta.coopvpn.net/ca.crt",
            "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAFallbackCaCertData==\n-----END CERTIFICATE-----\n",
        )

        with mock.patch.object(
            fetch_servers.requests,
            "get",
            side_effect=[provider_resp, service_resp, gateways_resp, cert_resp, ca_resp],
        ) as get_mock:
            candidates = fetch_servers.fetch_coopvpn()

        self.assertEqual(get_mock.call_count, 5)
        self.assertEqual(len(candidates), 1)
        ovpn = candidates[0]["ovpn_text"]
        self.assertIn("<ca>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAFallbackCaCertData==", ovpn)
        self.assertIn("<cert>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAClientOnlyCertData==", ovpn)


if __name__ == "__main__":
    unittest.main()
