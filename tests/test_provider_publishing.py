import json, os, tempfile, unittest
from unittest import mock
import fetch_servers

class ProviderPublishingTests(unittest.TestCase):
    def record(self, source="vpngate", ping=25, proto="udp", ip="198.51.100.10"):
        sid=fetch_servers.make_server_id(ip,1194,proto,source)
        return {"id":sid,"ip":ip,"port":1194,"protocol":proto,"country":"Test",
          "country_code":"US","flag_emoji":"🇺🇸","flag_url":"","isp":"Test","ping_ms":ping,
          "speed_mbps":10.0,"source":source,"_publishable":True,"username":"","password":"",
          "config_path":f"configs/{sid}.ovpn","config_url":f"{fetch_servers.CDN_BASE_URL}/configs/{sid}.ovpn",
          "_ovpn_text":"client\ndev tun\nproto udp\nremote 198.51.100.10 1194\n"}

    def test_provider_ids_do_not_collide(self):
        endpoint=("198.51.100.10",1194,"udp")
        ids={fetch_servers.make_server_id(*endpoint,source=x) for x in
             ("vpngate","riseup","fox3000foxy/OVPN-Configs-scraper")}
        self.assertEqual(len(ids),3)

    def test_publish_three_approved_sources(self):
        records=[self.record("vpngate"),self.record("riseup",ip="198.51.100.11"),
          self.record("fox3000foxy/OVPN-Configs-scraper",ip="198.51.100.12")]
        with tempfile.TemporaryDirectory() as temp:
            out=os.path.join(temp,"dist"); fetch_servers.write_output_bundle(records,out)
            with open(os.path.join(out,"servers_meta.json"),encoding="utf-8") as f: payload=json.load(f)
            self.assertEqual({x["source"].lower() for x in payload["servers"]},
              {"vpngate","riseup","fox3000foxy/ovpn-configs-scraper"})
            self.assertEqual(payload["total_servers"],3)

    def test_calyx_rejected(self):
        with tempfile.TemporaryDirectory() as temp, self.assertRaisesRegex(ValueError,"non-approved"):
            fetch_servers.write_output_bundle([self.record("calyx")],os.path.join(temp,"dist"))

    def test_tls_udp_never_uses_bare_send_false_positive(self):
        with mock.patch.object(fetch_servers,"check_tcp_health",return_value=(False,None)) as tcp, \
             mock.patch.object(fetch_servers.socket,"socket") as udp:
            self.assertEqual(fetch_servers.check_udp_health("198.51.100.10",53,True),(False,None))
        tcp.assert_called_once_with("198.51.100.10",53,has_tls_key=True)
        udp.assert_not_called()

    def test_tls_udp_uses_companion_tcp_rtt(self):
        with mock.patch.object(fetch_servers,"check_tcp_health",return_value=(True,42)) as tcp:
            self.assertEqual(fetch_servers.check_udp_health("198.51.100.10",53,True),(True,42))
        tcp.assert_called_once_with("198.51.100.10",53,has_tls_key=True)

    def test_max_ping_filter(self):
        records=[self.record(ping=800),self.record(ping=801,ip="198.51.100.11"),
                 self.record(ping=1210,ip="198.51.100.12"),self.record(ping=0,ip="198.51.100.13")]
        with mock.patch.object(fetch_servers,"MAX_PING_MS",800):
            self.assertEqual([x["ping_ms"] for x in fetch_servers.filter_max_ping_servers(records)],[800])

    def test_output_bundle_filters_high_latency_from_both_json_files(self):
        records=[self.record(ping=25),self.record(ping=1210,ip="198.51.100.11")]
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(fetch_servers,"MAX_PING_MS",800):
            out=os.path.join(temp,"dist"); fetch_servers.write_output_bundle(records,out)
            for filename in ("servers_meta.json","servers.json"):
                with open(os.path.join(out,filename),encoding="utf-8") as f: payload=json.load(f)
                self.assertEqual(payload["total_servers"],1)

    def test_failed_e2e_drops_entire_source_protocol_group(self):
        broken=[self.record("riseup",ping=10+i,ip=f"198.51.100.{10+i}") for i in range(5)]
        survivor=self.record("vpngate",proto="tcp",ip="198.51.100.30")
        with mock.patch.dict(os.environ,{"RUN_E2E_TESTS":"1"}), \
             mock.patch.object(fetch_servers,"install_openvpn_client",return_value=True), \
             mock.patch.object(fetch_servers,"run_openvpn_end_to_end",
                 side_effect=lambda item: (item["protocol"] == "tcp",
                     "verified" if item["protocol"] == "tcp" else "AUTH_FAILED: invalid certificate")) as attempt:
            result=fetch_servers.run_end_to_end_checks(broken+[survivor])
        self.assertEqual([x["id"] for x in result],[survivor["id"]])
        self.assertEqual(attempt.call_count,5)

    def test_vpngate_speed_conversion(self):
        import base64
        row=[""]*15; row[4:7]=["25000000","Test","US"]
        row[14]=base64.b64encode(b"client\nremote 198.51.100.1 1194 udp").decode()
        response=mock.Mock(text="header\n#comment\n"+",".join(row)); response.raise_for_status.return_value=None
        with mock.patch.object(fetch_servers.requests,"get",return_value=response):
            self.assertEqual(fetch_servers.fetch_vpngate()[0]["speed_mbps"],25.0)

    def test_dedup_prefers_vpngate(self):
        profile="client\nremote 198.51.100.1 1194 udp\n"
        unique=fetch_servers.deduplicate_candidates([
          {"ovpn_text":profile,"source":"fox3000foxy/OVPN-Configs-scraper"},
          {"ovpn_text":profile,"source":"VPNGate"}])
        self.assertEqual(next(iter(unique.values()))["source"],"VPNGate")

    def test_profile_patch_preserves_inline_keys(self):
        profile="client\ndev tun\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        patched=fetch_servers.patch_ovpn_config(profile,False)
        for tag in ("<ca>","<cert>","<key>","persist-tun"): self.assertIn(tag,patched)


class GeoEnrichmentTests(unittest.TestCase):
    def server(self, ip):
        return {"ip": ip, "country": "Unknown", "country_code": "XX", "isp": "Unknown",
                "city": None, "proxy": None, "geo_ok": False}

    def row(self, ip, **extra):
        base = {"status": "success", "query": ip, "country": "Japan", "countryCode": "JP",
                "continent": "Asia", "continentCode": "AS", "region": "13", "regionName": "Tokyo",
                "city": "Chiyoda", "lat": 35.68, "lon": 139.76, "timezone": "Asia/Tokyo",
                "offset": 32400, "isp": "Test ISP", "org": "Test Org", "as": "AS64500 Test",
                "asname": "TEST-AS", "mobile": False, "proxy": True, "hosting": True}
        base.update(extra)
        return base

    def ok_response(self, rows, headers=None):
        res = mock.Mock(status_code=200, headers=headers or {"X-Rl": "10", "X-Ttl": "30"})
        res.json.return_value = rows
        return res

    def test_all_fields_applied(self):
        s = self.server("203.0.113.5")
        with mock.patch.object(fetch_servers.requests, "post",
                               return_value=self.ok_response([self.row("203.0.113.5")])), \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s])
        self.assertEqual((s["city"], s["region_name"], s["timezone"]), ("Chiyoda", "Tokyo", "Asia/Tokyo"))
        self.assertIs(s["proxy"], True)
        self.assertIs(s["hosting"], True)
        self.assertIs(s["mobile"], False)
        self.assertEqual(s["asn"], "AS64500 Test")
        self.assertTrue(s["geo_ok"])

    def test_rows_matched_by_query_not_position(self):
        a, b = self.server("203.0.113.1"), self.server("203.0.113.2")
        rows = [self.row("203.0.113.2", city="B"), self.row("203.0.113.1", city="A")]
        with mock.patch.object(fetch_servers.requests, "post", return_value=self.ok_response(rows)), \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([a, b])
        self.assertEqual((a["city"], b["city"]), ("A", "B"))

    def test_failed_row_stays_unknown_not_faked(self):
        s = self.server("10.0.0.1")
        rows = [{"status": "fail", "message": "private range", "query": "10.0.0.1"}]
        with mock.patch.object(fetch_servers.requests, "post", return_value=self.ok_response(rows)), \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s])
        self.assertIsNone(s["city"])
        self.assertFalse(s["geo_ok"])

    def test_429_retries_then_succeeds(self):
        limited = mock.Mock(status_code=429, headers={"X-Ttl": "3"})
        s = self.server("203.0.113.5")
        with mock.patch.object(fetch_servers.requests, "post",
                               side_effect=[limited, self.ok_response([self.row("203.0.113.5")])]) as post, \
             mock.patch.object(fetch_servers.time, "sleep") as sleep:
            fetch_servers.enrich_with_geoip([s])
        self.assertEqual(post.call_count, 2)
        sleep.assert_any_call(4)
        self.assertTrue(s["geo_ok"])

    def test_batches_are_spaced_under_rate_limit(self):
        servers = [self.server(f"203.0.113.{i}") for i in range(1, 4)]
        rows = lambda batch: [self.row(x["ip"]) for x in batch]
        with mock.patch.object(fetch_servers, "GEO_BATCH_SIZE", 1), \
             mock.patch.object(fetch_servers.requests, "post",
                               side_effect=[self.ok_response([self.row(x["ip"])]) for x in servers]), \
             mock.patch.object(fetch_servers.time, "sleep") as sleep:
            fetch_servers.enrich_with_geoip(servers)
        self.assertGreaterEqual(sleep.call_count, 2)
        self.assertTrue(all(x["geo_ok"] for x in servers))

    def test_process_server_has_null_geo_defaults(self):
        item = {"ip": "203.0.113.5", "port": 1194, "protocol": "udp", "country": "X",
                "country_code": "US", "source": "vpngate", "ovpn_text": "client\n"}
        with mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 20)):
            rec = fetch_servers.process_server(item)
        for key in ("city", "region_name", "timezone", "mobile", "proxy", "hosting"):
            self.assertIsNone(rec[key])
        self.assertFalse(rec["geo_ok"])

if __name__=="__main__": unittest.main()
