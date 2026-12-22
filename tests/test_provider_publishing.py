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

    def test_github_scraper_omits_token_on_raw_and_rejects_unsafe_profiles(self):
        seen_headers = {}
        repo_res = mock.Mock(); repo_res.json.return_value = {"default_branch": "main"}; repo_res.raise_for_status.return_value = None
        tree_res = mock.Mock(); tree_res.json.return_value = {
            "tree": [
                {"type": "blob", "path": "no_ca.ovpn", "size": 100},
                {"type": "blob", "path": "weak.ovpn", "size": 200},
                {"type": "blob", "path": "ok.ovpn", "size": 200},
            ]
        }; tree_res.raise_for_status.return_value = None
        bodies = {
            "no_ca.ovpn": b"client\ndev tun\nremote 93.184.216.34 1194\n",
            "weak.ovpn": b"client\ndev tun\nremote 93.184.216.34 1194\ncipher BF-CBC\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n",
            "ok.ovpn": b"client\ndev tun\nremote 93.184.216.34 1194\ncipher AES-256-GCM\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n",
        }
        def fake_get(url, headers=None, **kwargs):
            seen_headers[url] = dict(headers or {})
            if url.endswith("/repos/owner/repo"):
                return repo_res
            if "/git/trees/" in url:
                return tree_res
            name = url.rsplit("/", 1)[-1]
            r = mock.Mock()
            r.raise_for_status.return_value = None
            r.iter_content.return_value = [bodies[name]]
            return r
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret_test"}), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            out = fetch_servers.fetch_github_ovpn_repository("owner/repo", "owner/repo")
        self.assertEqual(len(out), 1)
        for url, hdrs in seen_headers.items():
            if "raw.githubusercontent.com" in url:
                self.assertNotIn("Authorization", hdrs)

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

    def test_github_scraper_falls_back_to_tokenless_archive_on_403(self):
        import io, tarfile
        buf = io.BytesIO()
        valid = b"client\ndev tun\nremote 93.184.216.34 1194\ncipher AES-256-GCM\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n"
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("repo-main/good.ovpn")
            info.size = len(valid)
            tf.addfile(info, io.BytesIO(valid))
            sym = tarfile.TarInfo("repo-main/evil.ovpn")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
        tar_bytes = buf.getvalue()
        seen_headers = {}

        def fake_get(url, headers=None, **kwargs):
            seen_headers[url] = dict(headers or {})
            if "api.github.com" in url:
                r = mock.Mock()
                r.raise_for_status.side_effect = fetch_servers.requests.HTTPError("403 rate limited")
                return r
            r = mock.Mock()
            r.raise_for_status.return_value = None
            r.iter_content.return_value = [tar_bytes]
            return r

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret_test"}), \
             mock.patch.object(fetch_servers.requests, "get", side_effect=fake_get):
            out = fetch_servers.fetch_github_ovpn_repository("owner/repo", "owner/repo")
        self.assertEqual(len(out), 1)
        for url, hdrs in seen_headers.items():
            if "/archive/HEAD.tar.gz" in url:
                self.assertNotIn("Authorization", hdrs)


if __name__=="__main__": unittest.main()
