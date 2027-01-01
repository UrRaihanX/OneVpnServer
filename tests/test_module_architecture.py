import importlib
import os
import unittest
from unittest import mock

import fetch_servers


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ModularArchitectureTests(unittest.TestCase):
    EXPECTED_MODULES = (
        "onevpn_core",
        "onevpn_core.config",
        "onevpn_core.net",
        "onevpn_core.ovpn",
        "onevpn_core.providers",
        "onevpn_core.probing",
        "onevpn_core.geoip",
        "onevpn_core.e2e",
        "onevpn_core.history",
        "onevpn_core.bundle",
        "onevpn_core.pipeline",
    )

    def test_submodules_exist_and_expose_cohesive_symbols(self):
        loaded = {name: importlib.import_module(name) for name in self.EXPECTED_MODULES}
        self.assertTrue(hasattr(loaded["onevpn_core.config"], "MIN_SERVERS_THRESHOLD"))
        self.assertTrue(hasattr(loaded["onevpn_core.net"], "extract_server_endpoint"))
        self.assertTrue(hasattr(loaded["onevpn_core.ovpn"], "patch_ovpn_config"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_vpngate"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_riseup"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_coopvpn"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_autoovpn"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_vpnbook"))
        self.assertTrue(hasattr(loaded["onevpn_core.providers"], "fetch_vpngateserver"))
        self.assertTrue(hasattr(loaded["onevpn_core.probing"], "measure_endpoint_quality"))
        self.assertTrue(hasattr(loaded["onevpn_core.geoip"], "enrich_with_geoip"))
        self.assertTrue(hasattr(loaded["onevpn_core.e2e"], "run_end_to_end_checks"))
        self.assertTrue(hasattr(loaded["onevpn_core.history"], "check_fleet_drop_safety"))
        self.assertTrue(hasattr(loaded["onevpn_core.history"], "apply_history_and_scores"))
        self.assertTrue(hasattr(loaded["onevpn_core.bundle"], "validate_output_bundle"))
        self.assertTrue(hasattr(loaded["onevpn_core.bundle"], "write_output_bundle"))
        self.assertTrue(hasattr(loaded["onevpn_core.pipeline"], "deduplicate_candidates"))
        self.assertTrue(hasattr(loaded["onevpn_core.pipeline"], "main"))

    def test_fetch_servers_is_thin_backward_compatible_facade(self):
        facade_path = os.path.join(REPO_ROOT, "fetch_servers.py")
        with open(facade_path, encoding="utf-8") as f:
            line_count = sum(1 for _ in f)
        self.assertLess(line_count, 180, f"Expected fetch_servers.py facade < 180 lines, got {line_count}")

        item = {
            "ip": "198.51.100.42",
            "port": 1194,
            "protocol": "udp",
            "country": "Japan",
            "country_code": "JP",
            "source": "VPNGate",
            "ovpn_text": "client\ndev tun\nproto udp\nremote 198.51.100.42 1194\n",
        }
        with mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 33)):
            rec = fetch_servers.process_server(item)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["ping_ms"], 33)


if __name__ == "__main__":
    unittest.main()
