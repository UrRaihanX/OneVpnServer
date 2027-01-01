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
             ("vpngate","riseup","coopvpn","autoovpn","vpnbook","vpngateserver")}
        self.assertEqual(len(ids),6)

    def test_publish_approved_sources(self):
        records=[
            self.record("vpngate"),
            self.record("riseup",ip="198.51.100.11"),
            self.record("coopvpn",ip="198.51.100.12"),
            self.record("autoovpn",ip="198.51.100.13"),
            self.record("vpnbook",ip="198.51.100.14"),
            self.record("vpngateserver",ip="198.51.100.15"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            out=os.path.join(temp,"dist"); fetch_servers.write_output_bundle(records,out)
            with open(os.path.join(out,"servers_meta.json"),encoding="utf-8") as f: payload=json.load(f)
            self.assertEqual({x["source"].lower() for x in payload["servers"]},
              {"vpngate","riseup","coopvpn","autoovpn","vpnbook","vpngateserver"})
            self.assertEqual(payload["total_servers"],6)

    def test_calyx_and_scraped_sources_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            for rejected in ("calyx", "fox3000foxy/OVPN-Configs-scraper"):
                with self.assertRaisesRegex(ValueError,"non-approved"):
                    fetch_servers.write_output_bundle([self.record(rejected)],os.path.join(temp,"dist"))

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
        self.assertEqual(attempt.call_count,6)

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
          {"ovpn_text":profile,"source":"riseup"},
          {"ovpn_text":profile,"source":"VPNGate"}])
        self.assertEqual(next(iter(unique.values()))["source"],"VPNGate")

    def test_dedup_prefers_non_expired_cert_and_higher_speed(self):
        from tests.test_phase2_features import _make_self_signed_cert_pem
        expired_pem = _make_self_signed_cert_pem(-3)
        valid_pem = _make_self_signed_cert_pem(90)
        expired_vpngate = {
            "ovpn_text": f"client\ndev tun\nremote 198.51.100.1 1194 udp\n<cert>\n{expired_pem}</cert>\n",
            "source": "VPNGate",
            "speed_mbps": 100.0,
        }
        valid_vpngate_slow = {
            "ovpn_text": f"client\ndev tun\nremote 198.51.100.1 1194 udp\n<cert>\n{valid_pem}</cert>\n",
            "source": "VPNGate",
            "speed_mbps": 5.0,
        }
        valid_vpngate_fast = {
            "ovpn_text": f"client\ndev tun\nremote 198.51.100.1 1194 udp\n<cert>\n{valid_pem}</cert>\n",
            "source": "VPNGate",
            "speed_mbps": 45.0,
        }
        unique = fetch_servers.deduplicate_candidates([expired_vpngate, valid_vpngate_slow, valid_vpngate_fast])
        chosen = next(iter(unique.values()))
        self.assertEqual(chosen["speed_mbps"], 45.0)

    def test_profile_patch_preserves_inline_keys(self):
        profile="client\ndev tun\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        patched=fetch_servers.patch_ovpn_config(profile,False)
        for tag in ("<ca>","<cert>","<key>","persist-tun"): self.assertIn(tag,patched)

    def dns_lines(self, text):
        return [l.strip() for l in text.splitlines() if l.strip().lower().startswith("dhcp-option dns")]

    def test_profile_uses_only_filtering_dns(self):
        profile="client\ndev tun\ndhcp-option DNS 8.8.8.8\ndhcp-option DNS 1.1.1.1\ndhcp-option DNS6 2001:db8::1\nremote 198.51.100.10 1194\n"
        patched=fetch_servers.patch_ovpn_config(profile,False)
        self.assertEqual(self.dns_lines(patched),
                         [f"dhcp-option DNS {ip}" for ip in fetch_servers.FILTERING_DNS_SERVERS])
        self.assertNotIn("8.8.8.8",patched)
        self.assertNotIn("1.1.1.1",patched)
        self.assertNotIn("2001:db8",patched)

    def test_profile_blocks_server_pushed_dns(self):
        patched=fetch_servers.patch_ovpn_config("client\ndev tun\n",False)
        self.assertIn('pull-filter ignore "dhcp-option DNS"',patched)

    def test_patch_is_idempotent_for_dns(self):
        once=fetch_servers.patch_ovpn_config("client\ndev tun\n",False)
        twice=fetch_servers.patch_ovpn_config(once,False)
        self.assertEqual(self.dns_lines(once),self.dns_lines(twice))
        self.assertEqual(twice.count('pull-filter ignore "dhcp-option DNS"'),1)

    def test_dns_env_override_ignores_invalid_values(self):
        self.assertEqual(fetch_servers._parse_dns_servers("9.9.9.9, bad, 2001:db8::1,149.112.112.112"),
                         ["9.9.9.9","149.112.112.112"])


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
            fetch_servers.enrich_with_geoip([s], provider="ip-api")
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
            fetch_servers.enrich_with_geoip([a, b], provider="ip-api")
        self.assertEqual((a["city"], b["city"]), ("A", "B"))

    def test_failed_row_stays_unknown_not_faked(self):
        s = self.server("10.0.0.1")
        rows = [{"status": "fail", "message": "private range", "query": "10.0.0.1"}]
        with mock.patch.object(fetch_servers.requests, "post", return_value=self.ok_response(rows)), \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s], provider="ip-api")
        self.assertIsNone(s["city"])
        self.assertFalse(s["geo_ok"])

    def test_429_retries_then_succeeds(self):
        limited = mock.Mock(status_code=429, headers={"X-Ttl": "3"})
        s = self.server("203.0.113.5")
        with mock.patch.object(fetch_servers.requests, "post",
                               side_effect=[limited, self.ok_response([self.row("203.0.113.5")])]) as post, \
             mock.patch.object(fetch_servers.time, "sleep") as sleep:
            fetch_servers.enrich_with_geoip([s], provider="ip-api")
        self.assertEqual(post.call_count, 2)
        sleep.assert_any_call(4)
        self.assertTrue(s["geo_ok"])

    def test_batches_are_spaced_under_rate_limit(self):
        servers = [self.server(f"203.0.113.{i}") for i in range(1, 4)]
        with mock.patch.object(fetch_servers, "GEO_BATCH_SIZE", 1), \
             mock.patch.object(fetch_servers.requests, "post",
                               side_effect=[self.ok_response([self.row(x["ip"])]) for x in servers]), \
             mock.patch.object(fetch_servers.time, "sleep") as sleep:
            fetch_servers.enrich_with_geoip(servers, provider="ip-api")
        self.assertGreaterEqual(sleep.call_count, 2)
        self.assertTrue(all(x["geo_ok"] for x in servers))

    def test_batch_deduplicates_duplicate_ips(self):
        tcp_srv = {**self.server("203.0.113.55"), "protocol": "tcp"}
        udp_srv = {**self.server("203.0.113.55"), "protocol": "udp"}
        with mock.patch.object(
            fetch_servers.requests,
            "post",
            return_value=self.ok_response([self.row("203.0.113.55", city="Osaka")]),
        ) as post_mock, mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([tcp_srv, udp_srv], provider="ip-api")
        post_mock.assert_called_once()
        sent_payload = post_mock.call_args.kwargs.get("json") or post_mock.call_args[1].get("json")
        self.assertEqual(len(sent_payload), 1)
        self.assertEqual(sent_payload[0]["query"], "203.0.113.55")
        self.assertEqual((tcp_srv["city"], udp_srv["city"]), ("Osaka", "Osaka"))
        self.assertTrue(tcp_srv["geo_ok"] and udp_srv["geo_ok"])

    def test_default_https_geoip_and_7day_cache_and_fallback(self):
        self.assertEqual(fetch_servers.GEO_PROVIDER, "ip-api")

        # Default provider (ip-api) preserves proxy, hosting, and mobile detection.
        s_def = self.server("51.159.197.229")
        with mock.patch.object(
            fetch_servers.requests,
            "post",
            return_value=self.ok_response([self.row("51.159.197.229", proxy=True, hosting=True, mobile=False)]),
        ) as default_post, mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s_def], now_unix=500)
        default_post.assert_called_once()
        self.assertIs(s_def["proxy"], True)
        self.assertIs(s_def["hosting"], True)
        self.assertIs(s_def["mobile"], False)
        self.assertEqual(s_def["geo_source"], "ip-api.com")

        # When ip-api batch fails (returns None), default mode falls back to secondary ip-api.com/json/{ip}.
        s_fb = self.server("93.184.216.34")
        ipapi_single_resp = mock.Mock(status_code=200, headers={"X-Rl": "44", "X-Ttl": "60"})
        ipapi_single_resp.json.return_value = self.row(
            "93.184.216.34",
            proxy=True,
            hosting=True,
            mobile=False,
        )
        with mock.patch.object(fetch_servers, "post_geo_batch", return_value=(None, {})), \
             mock.patch.object(fetch_servers.requests, "get", return_value=ipapi_single_resp) as single_get, \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s_fb], now_unix=900)
        single_get.assert_called_once()
        self.assertEqual(single_get.call_args[0][0], "http://ip-api.com/json/93.184.216.34")
        self.assertEqual(
            (s_fb["proxy"], s_fb["hosting"], s_fb["mobile"], s_fb["geo_source"]),
            (True, True, False, "ip-api.com"),
        )

        # If both ip-api batch AND ip-api single fail (e.g. ip-api.com down/blocked), default mode cascades to HTTPS.
        s_https_cascade = self.server("93.184.216.34")
        ipapi_down = mock.Mock(status_code=503, headers={})
        ipwho_cascade = mock.Mock(status_code=200)
        ipwho_cascade.json.return_value = {
            "ip": "93.184.216.34",
            "success": True,
            "continent": "North America",
            "continent_code": "NA",
            "country": "Canada",
            "country_code": "CA",
            "region": "Quebec",
            "region_code": "QC",
            "city": "Montreal",
            "latitude": 45.5,
            "longitude": -73.58,
            "connection": {"asn": 7765, "org": "Koumbit", "isp": "Koumbit", "type": "hosting"},
            "timezone": {"id": "America/Toronto", "offset": -18000},
        }
        with mock.patch.object(fetch_servers, "post_geo_batch", return_value=(None, {})), \
             mock.patch.object(
                 fetch_servers.requests,
                 "get",
                 side_effect=lambda url, **kw: ipwho_cascade if url.startswith("https://") else ipapi_down,
             ), \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s_https_cascade], now_unix=950, provider="ip-api")
        self.assertTrue(s_https_cascade["geo_ok"])
        self.assertEqual(s_https_cascade["geo_source"], "ipwho.is")
        self.assertEqual(s_https_cascade["city"], "Montreal")

        # fetch_ipapi_single retries once on HTTP 429 using X-Ttl + 1 seconds.
        single_429 = mock.Mock(status_code=429, headers={"X-Ttl": "2"})
        with mock.patch.object(fetch_servers.requests, "get", side_effect=[single_429, ipapi_single_resp]) as retry_get, \
             mock.patch.object(fetch_servers.time, "sleep") as sleep_mock:
            row, headers = fetch_servers.fetch_ipapi_single("93.184.216.34")
        self.assertEqual(retry_get.call_count, 2)
        sleep_mock.assert_called_once_with(3)
        self.assertEqual(row["status"], "success")
        self.assertEqual(headers["X-Rl"], "44")

        ipwho_resp = mock.Mock(status_code=200)
        ipwho_resp.json.return_value = {
            "ip": "93.184.216.34",
            "success": True,
            "continent": "North America",
            "continent_code": "NA",
            "country": "Canada",
            "country_code": "CA",
            "region": "Quebec",
            "region_code": "QC",
            "city": "Montreal",
            "latitude": 45.5,
            "longitude": -73.58,
            "connection": {"asn": 7765, "org": "Koumbit", "isp": "Koumbit", "type": "hosting"},
            "timezone": {"id": "America/Toronto", "offset": -18000},
        }

        # Explicit HTTPS mode uses ipwho.is primary without calling HTTP post.
        s1 = self.server("93.184.216.34")
        with mock.patch.object(fetch_servers.requests, "get", return_value=ipwho_resp) as https_get, \
             mock.patch.object(fetch_servers.requests, "post") as http_post:
            cache = fetch_servers.enrich_with_geoip([s1], now_unix=1000, provider="https")
        http_post.assert_not_called()
        https_get.assert_called_once()
        self.assertTrue(https_get.call_args[0][0].startswith("https://"))
        self.assertEqual((s1["country"], s1["city"], s1["geo_source"]), ("Canada", "Montreal", "ipwho.is"))
        self.assertIs(s1["hosting"], True)
        self.assertEqual(s1["asn"], "AS7765 Koumbit")

        # Second run hits 7-day cache with zero network requests
        s1_cached = self.server("93.184.216.34")
        with mock.patch.object(fetch_servers.requests, "get") as https_get2:
            fetch_servers.enrich_with_geoip([s1_cached], geo_cache=cache, now_unix=2000, provider="https")
        https_get2.assert_not_called()
        self.assertEqual(s1_cached["city"], "Montreal")
        self.assertTrue(s1_cached["geo_ok"])

        # HTTPS fallback to freeipapi.com when ipwho.is fails
        s2 = self.server("1.1.1.1")
        fail_resp = mock.Mock(status_code=503)
        fallback_resp = mock.Mock(status_code=200)
        fallback_resp.json.return_value = {
            "ipAddress": "1.1.1.1",
            "countryName": "Australia",
            "countryCode": "AU",
            "continent": "Oceania",
            "continentCode": "OC",
            "regionCode": "QLD",
            "regionName": "Queensland",
            "cityName": "Brisbane",
            "latitude": -27.47,
            "longitude": 153.02,
            "timeZones": ["Australia/Brisbane"],
            "asn": 13335,
            "asnOrganization": "Cloudflare",
            "isProxy": False,
        }
        with mock.patch.object(fetch_servers.requests, "get", side_effect=[fail_resp, fallback_resp]) as https_fb:
            fetch_servers.enrich_with_geoip([s2], now_unix=3000, provider="https")
        self.assertEqual(https_fb.call_count, 2)
        self.assertTrue(all(c[0][0].startswith("https://") for c in https_fb.call_args_list))
        self.assertEqual((s2["country"], s2["city"], s2["geo_source"]), ("Australia", "Brisbane", "freeipapi.com"))

    def test_multi_sample_quality_and_openvpn_telemetry_helpers(self):
        # 3 samples: 20ms, fail, 40ms -> median 40ms (sorted [20, 40] idx 1) or jitter 20.0, loss 33.3%
        with mock.patch.object(
            fetch_servers,
            "check_server_health",
            side_effect=[(True, 20), (False, None), (True, 50)],
        ) as probe:
            q = fetch_servers.measure_endpoint_quality("93.184.216.34", 1194, "udp", samples=3)
        self.assertEqual(probe.call_count, 3)
        self.assertTrue(q["alive"])
        self.assertEqual(q["jitter_ms"], 30.0)
        self.assertEqual(q["packet_loss_percent"], 33.3)

        # Dead endpoint fast-fails on first sample
        with mock.patch.object(fetch_servers, "check_server_health", return_value=(False, None)) as dead_probe:
            q_dead = fetch_servers.measure_endpoint_quality("93.184.216.34", 1194, "udp", samples=3)
        self.assertEqual(dead_probe.call_count, 1)
        self.assertFalse(q_dead["alive"])
        self.assertEqual(q_dead["packet_loss_percent"], 100.0)

        log_sample = (
            "2026-12-25 04:00:01 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384\n"
            "2026-12-25 04:00:01 Outgoing Data Channel: Cipher 'AES-256-GCM' initialized with 256 bit key\n"
        )
        tls = fetch_servers.parse_openvpn_log_telemetry(log_sample)
        self.assertEqual(tls["tls_version"], "TLSv1.3")
        self.assertEqual(tls["tls_cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(tls["data_cipher"], "AES-256-GCM")

        patched = fetch_servers.patch_ovpn_config("client\ndev tun\nremote 93.184.216.34 1194\n", False)
        leaks = fetch_servers.inspect_profile_leak_protection(patched)
        self.assertTrue(leaks["dns_leak_protected"])
        self.assertTrue(leaks["ipv6_leak_protected"])
        self.assertFalse(fetch_servers.has_public_ipv6_in_addr_output("    inet6 fd15:53b6:dead::2/64 scope global \n"))
        self.assertFalse(fetch_servers.has_public_ipv6_in_addr_output("    inet6 fe80::1/64 scope link \n"))
        self.assertTrue(fetch_servers.has_public_ipv6_in_addr_output("    inet6 2606:4700:4700::1111/64 scope global \n"))

    def test_speedtest_parser_and_tunnel_runner(self):
        self.assertEqual(fetch_servers.parse_curl_speedtest_output("200 524288 1250000.0"), 10.0)
        self.assertIsNone(fetch_servers.parse_curl_speedtest_output("503 524288 1250000.0"))
        self.assertIsNone(fetch_servers.parse_curl_speedtest_output("200 0 1250000.0"))
        self.assertIsNone(fetch_servers.parse_curl_speedtest_output("not-valid-output"))

        fake_down = mock.Mock(returncode=0, stdout="200 524288 2500000.0")
        fake_up = mock.Mock(returncode=0, stdout="200 262144 625000.0")
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(fetch_servers.subprocess, "run", side_effect=[fake_down, fake_up]) as run_mock:
            down_mbps, up_mbps = fetch_servers.run_tunnel_speedtest(
                "tunovpn0", "162.159.192.1", "tunovpn0", tmp, {"PATH": "/usr/bin"}
            )
        self.assertEqual(down_mbps, 20.0)
        self.assertEqual(up_mbps, 5.0)
        self.assertEqual(run_mock.call_count, 2)
        self.assertIn("--interface", run_mock.call_args_list[0][0][0])
        self.assertIn("--interface", run_mock.call_args_list[1][0][0])

        # Download transport failure (e.g., curl timeout 28) skips upload probe to avoid double timeout.
        fake_timeout = mock.Mock(returncode=28, stdout="")
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(fetch_servers.subprocess, "run", return_value=fake_timeout) as timeout_mock:
            down_t, up_t = fetch_servers.run_tunnel_speedtest(
                "tunovpn0", "162.159.192.1", "tunovpn0", tmp, {"PATH": "/usr/bin"}
            )
        self.assertIsNone(down_t)
        self.assertIsNone(up_t)
        self.assertEqual(timeout_mock.call_count, 1)

        # Measured download_mbps overrides missing CSV speed_mbps (e.g. RiseupVPN)
        base_srv = {"ping_ms": 40, "uptime_percent": 100.0, "uptime_checks": 10, "e2e_verified": True, "speed_mbps": 0.0}
        srv_measured = {**base_srv, "download_mbps": 50.0}
        self.assertGreater(fetch_servers.compute_server_score(srv_measured), fetch_servers.compute_server_score(base_srv))

    def test_https_geoip_skips_exhausted_primary_and_retries_fallback_429(self):
        s1 = self.server("93.184.216.34")
        s2 = self.server("1.1.1.1")
        ipwho_limit = mock.Mock(status_code=200)
        ipwho_limit.json.return_value = {"success": False, "message": "You've hit the monthly limit"}
        fb_429 = mock.Mock(status_code=429)
        fb_ok = mock.Mock(status_code=200)
        fb_ok.json.return_value = {
            "ipAddress": "1.1.1.1",
            "countryName": "Australia",
            "countryCode": "AU",
            "continent": "Oceania",
            "continentCode": "OC",
            "regionCode": "QLD",
            "regionName": "Queensland",
            "cityName": "Brisbane",
            "latitude": -27.47,
            "longitude": 153.02,
            "timeZones": ["Australia/Brisbane"],
            "asn": 13335,
            "asnOrganization": "Cloudflare",
            "isProxy": False,
        }

        def fake_get(url, headers=None, timeout=10):
            if "ipwho.is" in url:
                return ipwho_limit
            if url.endswith("/1.1.1.1"):
                return fb_ok
            return fb_ok

        # Use 1 worker so execution order is deterministic: s1 exhausts primary, s2 skips primary.
        with mock.patch.object(fetch_servers, "GEO_HTTPS_WORKERS", 1), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get) as get_mock, \
             mock.patch.object(fetch_servers.time, "sleep"):
            fetch_servers.enrich_with_geoip([s1, s2], now_unix=4000, provider="https")
        ipwho_calls = [c[0][0] for c in get_mock.call_args_list if "ipwho.is" in c[0][0]]
        self.assertEqual(len(ipwho_calls), 1)
        self.assertTrue(s1["geo_ok"])
        self.assertTrue(s2["geo_ok"])

        # Direct test of freeipapi.com HTTP 429 single retry
        with mock.patch.object(fetch_servers.requests, "get", side_effect=[fb_429, fb_ok]) as fb_mock, \
             mock.patch.object(fetch_servers.time, "sleep") as sleep_mock:
            row = fetch_servers.fetch_https_geo_single("1.1.1.1", state={"primary_exhausted": True})
        self.assertIsNotNone(row)
        self.assertEqual(row["_geo_source"], "freeipapi.com")
        self.assertEqual(fb_mock.call_count, 2)
        sleep_mock.assert_called_once_with(2)

    def test_process_server_has_null_geo_defaults(self):
        item = {"ip": "203.0.113.5", "port": 1194, "protocol": "udp", "country": "X",
                "country_code": "US", "source": "vpngate", "ovpn_text": "client\n"}
        with mock.patch.object(fetch_servers, "check_server_health", return_value=(True, 20)):
            rec = fetch_servers.process_server(item)
        for key in ("city", "region_name", "timezone", "mobile", "proxy", "hosting", "download_mbps", "upload_mbps"):
            self.assertIsNone(rec[key])
        self.assertFalse(rec["geo_ok"])
        self.assertEqual(rec["jitter_ms"], 0.0)
        self.assertEqual(rec["packet_loss_percent"], 0.0)


class SecurityHardeningTests(unittest.TestCase):
    def test_make_safe_test_profile_blocks_dash_prefix_and_connection_bypass(self):
        malicious = "\n".join([
            "client",
            "dev tun",
            "proto udp",
            "remote 93.184.216.34 1194",
            "--plugin /tmp/evil.so",
            "--config /etc/shadow",
            "--log /etc/cron.d/pwn",
            "--status /tmp/leak 1",
            "tls-export-cert /tmp/certs",
            "http-proxy 169.254.169.254 80",
            "socks-proxy 127.0.0.1 1080",
            "ca /etc/passwd",
            "<connection>",
            "remote 127.0.0.1 80",
            "http-proxy 169.254.169.254 80",
            "</connection>",
            "<ca>",
            "-----BEGIN CERTIFICATE-----",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
            "-----END CERTIFICATE-----",
            "</ca>",
        ])
        safe, err = fetch_servers.make_safe_test_profile(malicious, pinned_ip="93.184.216.34", pinned_port=1194)
        self.assertIsNone(err)
        for forbidden in (
            "plugin", "/etc/shadow", "cron.d", "status", "tls-export-cert",
            "http-proxy", "socks-proxy", "ca /etc/passwd", "<connection>", "169.254.169.254", "127.0.0.1",
        ):
            self.assertNotIn(forbidden, safe)
        self.assertIn("remote 93.184.216.34 1194", safe)
        self.assertIn("<ca>", safe)
        self.assertIn("script-security 0", safe)

    def test_make_safe_test_profile_rejects_private_ip_pin(self):
        profile = "client\ndev tun\nremote 127.0.0.1 1194\n"
        safe, err = fetch_servers.make_safe_test_profile(profile, pinned_ip="127.0.0.1", pinned_port=1194)
        self.assertIsNone(safe)
        self.assertIn("public IPv4", err)

    def test_patch_ovpn_config_allowlist_strips_dangerous_directives(self):
        raw = "\n".join([
            "client",
            "dev tun",
            "proto tcp",
            "remote 93.184.216.34 443",
            "log /tmp/overwrite",
            "writepid /tmp/pid",
            "management-client",
            "daemon",
            "http-proxy 1.2.3.4 8080",
            "--script-security 2",
            "tls-version-min 1.0",
            "cipher BF-CBC",
            "auth none",
            "<connection>",
            "http-proxy evil.example 8080",
            "</connection>",
            "<ca>",
            "-----BEGIN CERTIFICATE-----",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
            "-----END CERTIFICATE-----",
            "</ca>",
        ])
        patched = fetch_servers.patch_ovpn_config(raw, False)
        for bad in (
            "log ", "writepid", "management", "daemon", "http-proxy",
            "script-security", "tls-version-min 1.0", "BF-CBC", "auth none", "<connection>", "evil.example",
        ):
            self.assertNotIn(bad, patched)
        self.assertIn("remote 93.184.216.34 443", patched)
        self.assertIn("<ca>", patched)

    def test_patch_ovpn_rejects_private_ip_strips_extra_remotes_and_guards_leap_redirects_and_single_worker_slot(self):
        # 1. patch_ovpn_config must reject private/loopback/metadata IPv4 literals
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1"):
            with self.assertRaises(ValueError):
                fetch_servers.patch_ovpn_config(f"client\ndev tun\nremote {bad_ip} 1194\n", False)

        # 2. patch_ovpn_config must emit at most one remote directive
        multi = fetch_servers.patch_ovpn_config(
            "client\ndev tun\nremote 93.184.216.34 443\nremote 93.184.216.35 1194\n",
            False,
        )
        remote_lines = [line for line in multi.splitlines() if line.strip().startswith("remote ")]
        self.assertEqual(remote_lines, ["remote 93.184.216.34 443"])

        # 3. fetch_leap_provider must reject redirects to HTTP or private/metadata hosts
        provider_resp = mock.Mock(url="https://riseup.net/provider.json")
        provider_resp.raise_for_status.return_value = None
        provider_resp.json.return_value = {
            "api_uri": "https://api.black.riseup.net",
            "api_version": "3",
            "ca_cert_uri": "https://black.riseup.net/ca.crt",
        }
        redirected_ca = mock.Mock(
            url="http://169.254.169.254/latest/meta-data/",
            text="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        redirected_ca.raise_for_status.return_value = None
        with mock.patch.object(fetch_servers.requests, "get", side_effect=[provider_resp, redirected_ca]):
            self.assertEqual(
                fetch_servers.fetch_leap_provider("RiseupVPN", "https://riseup.net/provider.json", "riseup"),
                [],
            )

        # 4. E2E_MAX_WORKERS=1 must still assign an isolated slot_id (0 -> tunovpn0, table 120) instead of None
        observed_slots = []
        srv = {
            "id": "198_51_100_10_1194_tcp",
            "ip": "198.51.100.10",
            "port": 1194,
            "protocol": "tcp",
            "source": "VPNGate",
            "ping_ms": 20,
            "_publishable": True,
            "_has_tls_key": False,
            "_ovpn_text": "client\ndev tun\nproto tcp\nremote 198.51.100.10 1194\n",
        }
        with mock.patch.dict(os.environ, {"RUN_E2E_TESTS": "1"}), \
             mock.patch.object(fetch_servers, "install_openvpn_client", return_value=True), \
             mock.patch.object(fetch_servers, "E2E_MAX_WORKERS", 1), \
             mock.patch.object(
                 fetch_servers,
                 "run_openvpn_end_to_end",
                 side_effect=lambda item: (observed_slots.append(getattr(fetch_servers._E2E_THREAD_LOCAL, "slot_id", None)) or True, "ok"),
             ):
            fetch_servers.run_end_to_end_checks([srv])
        self.assertEqual(observed_slots, [0])

    def test_private_and_reserved_ips_rejected_and_hostname_pinned(self):
        for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1"):
            ip, _, _, _ = fetch_servers.extract_server_endpoint(f"client\nremote {bad_ip} 1194\n")
            self.assertIsNone(ip, f"Expected {bad_ip} to be rejected")
        with mock.patch.object(fetch_servers.socket, "gethostbyname", return_value="93.184.216.34"):
            unique = fetch_servers.deduplicate_candidates([
                {"ovpn_text": "client\ndev tun\nremote rebind.example 1194 udp\n", "source": "VPNGate"},
            ])
        item = next(iter(unique.values()))
        self.assertEqual(item["ip"], "93.184.216.34")
        self.assertIn("remote 93.184.216.34 1194 udp", item["ovpn_text"])
        self.assertNotIn("rebind.example", item["ovpn_text"])

    def test_udp_probe_uses_zero_initial_packet_id(self):
        sent = []
        fake_sock = mock.Mock()
        fake_sock.send.side_effect = lambda p: sent.append(p)
        fake_sock.recv.return_value = b"\x40" + b"\x00" * 13  # opcode 8 (HARD_RESET_SERVER_V2)
        with mock.patch.object(fetch_servers.socket, "socket", return_value=fake_sock):
            alive, ping = fetch_servers.check_udp_health("93.184.216.34", 1194, has_tls_key=False)
        self.assertTrue(alive)
        self.assertIsNotNone(ping)
        self.assertEqual(len(sent[0]), 14)
        self.assertEqual(sent[0][0], 0x38)
        self.assertEqual(sent[0][9:14], b"\x00\x00\x00\x00\x00")

    def test_write_output_bundle_emits_matching_config_sha256(self):
        import hashlib
        rec = ProviderPublishingTests().record("vpngate", ip="93.184.216.34")
        with tempfile.TemporaryDirectory() as temp:
            out = os.path.join(temp, "dist")
            fetch_servers.write_output_bundle([rec], out)
            with open(os.path.join(out, "servers_meta.json"), encoding="utf-8") as f:
                meta = json.load(f)
            expected = hashlib.sha256(rec["_ovpn_text"].encode("utf-8")).hexdigest()
            self.assertEqual(meta["servers"][0]["config_sha256"], expected)

    def test_apply_geo_sanitizes_untrusted_http_metadata(self):
        srv = {"country": "Unknown", "country_code": "XX"}
        fetch_servers.apply_geo(srv, {
            "country": "Japan\n|<script>",
            "countryCode": "JP",
            "continent": "Asia",
            "continentCode": "AS",
            "lat": 999.0,
            "lon": -200.0,
            "offset": 999999,
            "city": "Tokyo\x00`bad`",
        })
        self.assertNotIn("<", srv["country"])
        self.assertNotIn("|", srv["country"])
        self.assertIsNone(srv["latitude"])
        self.assertIsNone(srv["longitude"])
        self.assertIsNone(srv["utc_offset_seconds"])
        self.assertNotIn("`", srv["city"])

    def test_sign_manifest_produces_verifiable_ed25519_signatures(self):
        import base64, sign_manifest
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        from cryptography.exceptions import InvalidSignature

        key = Ed25519PrivateKey.generate()
        seed_b64 = base64.b64encode(
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        pub = key.public_key()
        rec = ProviderPublishingTests().record("vpngate", ip="93.184.216.34")
        with tempfile.TemporaryDirectory() as temp:
            out = os.path.join(temp, "dist")
            fetch_servers.write_output_bundle([rec], out)
            written = sign_manifest.sign_bundle(out, seed_b64)
            self.assertEqual(len(written), 2)
            for name in ("servers_meta.json", "servers.json"):
                with open(os.path.join(out, name), "rb") as f:
                    raw = f.read()
                with open(os.path.join(out, name + ".sig"), encoding="ascii") as f:
                    sig = base64.b64decode(f.read().strip())
                pub.verify(sig, raw)
                with self.assertRaises(InvalidSignature):
                    pub.verify(sig, raw + b" ")


if __name__=="__main__": unittest.main()
