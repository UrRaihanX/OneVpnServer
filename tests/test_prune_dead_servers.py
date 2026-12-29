import json
import os
import tempfile
import unittest
from unittest import mock

import prune_dead_servers


class PruneDeadServersTests(unittest.TestCase):
    def _make_snapshot(self, root: str, count: int = 6, expired_idx: int | None = None):
        os.makedirs(os.path.join(root, "configs"), exist_ok=True)
        meta_servers = []
        full_servers = []
        for i in range(count):
            sid = f"198_51_100_{10 + i}_1194_udp"
            cp = f"configs/{sid}.ovpn"
            ovpn = f"client\ndev tun\nproto udp\nremote 198.51.100.{10 + i} 1194\n"
            with open(os.path.join(root, cp), "w", encoding="utf-8") as f:
                f.write(ovpn)
            rec = {
                "id": sid,
                "ip": f"198.51.100.{10 + i}",
                "port": 1194,
                "protocol": "udp",
                "country": "Japan",
                "country_code": "JP",
                "ping_ms": 20 + i,
                "source": "VPNGate",
                "config_path": cp,
                "client_ping": {"protocol": "udp", "host": f"198.51.100.{10 + i}", "port": 1194, "has_tls_key": False},
                "cert_not_after_unix": 500 if expired_idx == i else 9999999999,
                "last_verified_unix": 1000,
            }
            meta_servers.append(rec)
            full_servers.append({**rec, "ovpn_base64": "Y2xpZW50"})

        with open(os.path.join(root, "servers_meta.json"), "w", encoding="utf-8") as f:
            json.dump({"app": "OneVPN", "last_updated_unix": 1000, "total_servers": count, "servers": meta_servers}, f)
        with open(os.path.join(root, "servers.json"), "w", encoding="utf-8") as f:
            json.dump({"app": "OneVPN", "last_updated_unix": 1000, "total_servers": count, "servers": full_servers}, f)
        with open(os.path.join(root, "history.json"), "w", encoding="utf-8") as f:
            json.dump({"max_window": 48, "servers": {}}, f)

    def test_no_prune_when_all_servers_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)
            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", return_value=(True, 30)):
                summary = prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2000)
            self.assertFalse(summary["needs_publish"])
            self.assertFalse(summary["needs_full_refresh"])
            self.assertEqual(summary["removed_count"], 0)
            self.assertFalse(os.path.exists(out_dir))

    def test_prunes_dead_and_expired_servers_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=7, expired_idx=0)

            def fake_health(ip, port, proto, has_tls_key=False):
                if ip == "198.51.100.11":
                    return False, None
                return True, 25

            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", side_effect=fake_health):
                summary = prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2000)

            self.assertTrue(summary["needs_publish"])
            self.assertFalse(summary["needs_full_refresh"])
            self.assertEqual(summary["removed_count"], 2)
            self.assertEqual(summary["remaining_count"], 5)
            with open(os.path.join(out_dir, "servers_meta.json"), encoding="utf-8") as f:
                meta = json.load(f)
            self.assertEqual(meta["total_servers"], 5)
            self.assertEqual(len(meta["servers"]), 5)
            self.assertEqual(meta["last_updated_unix"], 1000)
            self.assertEqual(meta["last_pruned_unix"], 2000)
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "history.json")))
            self.assertFalse(os.path.exists(os.path.join(out_dir, "configs/198_51_100_11_1194_udp.ovpn")))

    def test_triggers_full_refresh_and_preserves_data_below_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)
            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", return_value=(False, None)):
                summary = prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2000)
            self.assertFalse(summary["needs_publish"])
            self.assertTrue(summary["needs_full_refresh"])
            self.assertEqual(summary["remaining_count"], 0)
            self.assertFalse(os.path.exists(out_dir))

    def test_prune_blocks_sudden_mass_drop_above_min_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            # 20 live servers, 14 suddenly time out leaving 6 (>= MIN_SERVERS_THRESHOLD=5, but 70% sudden drop)
            self._make_snapshot(in_dir, count=20)
            survivors = {f"198.51.100.{10 + i}" for i in range(6)}
            with mock.patch.object(
                prune_dead_servers.fetch_servers,
                "check_server_health",
                side_effect=lambda ip, port, proto, has_tls_key=False: ((True, 30) if ip in survivors else (False, None)),
            ):
                summary = prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2000)
            self.assertFalse(summary["needs_publish"])
            self.assertTrue(summary["needs_full_refresh"])
            self.assertEqual(summary["remaining_count"], 6)
            self.assertFalse(os.path.exists(out_dir))


    def test_prune_workflow_fails_closed_on_unexpected_error(self):
        wf_path = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "prune-dead-servers.yml")
        with open(wf_path, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("steps.prune_step.outcome == 'failure'", content)
        self.assertIn("steps.prune_step.outputs.needs_full_refresh != 'true'", content)

    def test_prune_records_mid_interval_downtime_and_preserves_geo_cache(self):
        import fetch_servers
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)
            dead_sid = "198_51_100_11_1194_udp"
            alive_sid = "198_51_100_10_1194_udp"
            initial_history = {
                "max_window": 48,
                "last_updated_unix": 1000,
                "servers": {
                    dead_sid: {"h": "111", "last_seen_unix": 1000},
                    alive_sid: {"h": "111", "last_seen_unix": 1000},
                },
                "geo_cache": {"198.51.100.10": {"ts": 1000, "row": {"status": "success", "countryCode": "JP"}}},
            }
            with open(os.path.join(in_dir, "history.json"), "w", encoding="utf-8") as hf:
                json.dump(initial_history, hf)

            def fake_health(ip, port, proto, has_tls_key=False):
                return (False, None) if ip == "198.51.100.11" else (True, 25)

            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", side_effect=fake_health):
                prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=1300)

            loaded = fetch_servers.load_uptime_history(os.path.join(out_dir, "history.json"))
            self.assertEqual(loaded["servers"][dead_sid]["h"], "1110")
            self.assertIn("198.51.100.10", loaded["geo_cache"])

            # Next full update at t=2800: dead_sid comes back alive -> history reflects real flap ("11101" = 80%)
            live = [{"id": dead_sid, "ping_ms": 25, "speed_mbps": 10.0, "e2e_verified": True}]
            nxt = fetch_servers.apply_history_and_scores(live, loaded, now_unix=2800)
            self.assertEqual(nxt["servers"][dead_sid]["h"], "11101")
            self.assertEqual(live[0]["uptime_percent"], 80.0)
            # alive_sid was absent at t=2800 and NOT pruned at t=1300 -> gets single "0" ("1110")
            self.assertEqual(nxt["servers"][alive_sid]["h"], "1110")

            # Rapid re-run 120s later (< 900s) does not inflate uptime_checks
            nxt_rapid = fetch_servers.apply_history_and_scores(live, nxt, now_unix=2920)
            self.assertEqual(nxt_rapid["servers"][dead_sid]["h"], "11101")
            self.assertEqual(live[0]["uptime_checks"], 5)

            # Rapid re-run right after a mid-interval prune MUST preserve the '0' outage
            live_after_prune = [{"id": dead_sid, "ping_ms": 25, "speed_mbps": 10.0, "e2e_verified": True}]
            nxt_preserve = fetch_servers.apply_history_and_scores(live_after_prune, loaded, now_unix=1400)
            self.assertEqual(nxt_preserve["servers"][dead_sid]["h"], "11101")
            self.assertEqual(live_after_prune[0]["uptime_percent"], 80.0)

    def test_prune_resorts_surviving_servers_by_score_and_ping(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)

            def fake_health(ip, port, proto, has_tls_key=False):
                if ip == "198.51.100.15":
                    return False, None
                if ip == "198.51.100.10":
                    return True, 350
                if ip == "198.51.100.14":
                    return True, 18
                return True, 120

            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", side_effect=fake_health):
                summary = prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2500)

            self.assertTrue(summary["needs_publish"])
            with open(os.path.join(out_dir, "servers_meta.json"), encoding="utf-8") as f:
                meta = json.load(f)
            with open(os.path.join(out_dir, "servers.json"), encoding="utf-8") as f:
                full = json.load(f)
            self.assertEqual(meta["servers"][0]["ip"], "198.51.100.14")
            self.assertEqual(meta["servers"][-1]["ip"], "198.51.100.10")
            self.assertEqual([s["id"] for s in meta["servers"]], [s["id"] for s in full["servers"]])

    def test_prune_rejects_path_traversal_and_manifest_parity_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)
            outside_secret = os.path.join(tmp, "secret.ovpn")
            with open(outside_secret, "w", encoding="utf-8") as f:
                f.write("secret")
            meta_path = os.path.join(in_dir, "servers_meta.json")
            with open(meta_path, encoding="utf-8") as f:
                meta = json.load(f)
            meta["servers"][0]["config_path"] = "../secret.ovpn"
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(meta, f)

            def fake_health(ip, port, proto, has_tls_key=False):
                return (False, None) if ip == "198.51.100.15" else (True, 25)

            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", side_effect=fake_health):
                with self.assertRaises(ValueError):
                    prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2500)
            self.assertFalse(os.path.exists(out_dir))

        with tempfile.TemporaryDirectory() as tmp:
            in_dir = os.path.join(tmp, "in")
            out_dir = os.path.join(tmp, "out")
            self._make_snapshot(in_dir, count=6)
            full_path = os.path.join(in_dir, "servers.json")
            with open(full_path, encoding="utf-8") as f:
                full = json.load(f)
            # Drop one live server from servers.json to simulate corrupt parity
            full["servers"] = full["servers"][1:]
            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(full, f)

            with mock.patch.object(prune_dead_servers.fetch_servers, "check_server_health", side_effect=fake_health):
                with self.assertRaises(ValueError):
                    prune_dead_servers.prune_snapshot(in_dir, out_dir, now_unix=2500)
            self.assertFalse(os.path.exists(out_dir))


if __name__ == "__main__":
    unittest.main()

