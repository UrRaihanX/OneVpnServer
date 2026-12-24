import os
import re
import csv
import json
import time
import shutil
import socket
import base64
import hashlib
import ssl
import queue
import threading
import subprocess
import tempfile
import ipaddress
from datetime import timezone
from urllib.parse import quote
import requests
from cryptography import x509
from io import StringIO
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HEALTH_CHECK_TIMEOUT = float(os.environ.get("HEALTH_CHECK_TIMEOUT", "2.0"))
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "30"))
MIN_SERVERS_THRESHOLD = int(os.environ.get("MIN_SERVERS_THRESHOLD", "5"))
MAX_PING_MS = int(os.environ.get("MAX_PING_MS", "800"))
E2E_MAX_WORKERS = int(os.environ.get("E2E_MAX_WORKERS", "10"))
E2E_TIME_BUDGET_SECONDS = float(os.environ.get("E2E_TIME_BUDGET_SECONDS", "360"))
E2E_HANDSHAKE_TIMEOUT_SECONDS = float(os.environ.get("E2E_HANDSHAKE_TIMEOUT_SECONDS", "22"))
E2E_MAX_TESTS_PER_GROUP = int(os.environ.get("E2E_MAX_TESTS_PER_GROUP", "0"))
E2E_SHARED_INFRA_TARGET_PASSES = int(os.environ.get("E2E_SHARED_INFRA_TARGET_PASSES", "0"))
E2E_SHARED_INFRA_MAX_ATTEMPTS = int(os.environ.get("E2E_SHARED_INFRA_MAX_ATTEMPTS", "0"))
E2E_REQUIRE_VERIFIED = os.environ.get("E2E_REQUIRE_VERIFIED", "1").strip().lower() not in {"0", "false", "no"}
_E2E_THREAD_LOCAL = threading.local()
HISTORY_INPUT_PATH = os.environ.get("HISTORY_INPUT_PATH", "")
HISTORY_MAX_RUNS = int(os.environ.get("HISTORY_MAX_RUNS", "48"))
OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "dist")
DATA_BRANCH = os.environ.get("DATA_BRANCH", "data")
GITHUB_REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "UrRaihanX/OneVpnServer")
CDN_BASE_URL = f"https://cdn.jsdelivr.net/gh/{GITHUB_REPOSITORY}@{DATA_BRANCH}"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )
}

# Resolvers written into every published profile. Default is Cloudflare
# 1.1.1.2 / 1.0.0.2, which blocks malware and phishing domains (not ads or trackers).
# Override with FILTERING_DNS_SERVERS="ip1,ip2" (IPv4 only).
def _parse_dns_servers(raw: str):
    servers = []
    for item in raw.split(","):
        item = item.strip()
        try:
            if isinstance(ipaddress.ip_address(item), ipaddress.IPv4Address):
                servers.append(item)
        except ValueError:
            continue
    return servers


FILTERING_DNS_SERVERS = _parse_dns_servers(
    os.environ.get("FILTERING_DNS_SERVERS", "1.1.1.2,1.0.0.2")
) or ["1.1.1.2", "1.0.0.2"]

INVALID_COUNTRY_CODES = {"", "XX", "UN", "ZZ", "UNKNOWN"}
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
REMOTE_RE = re.compile(
    r"^\s*remote\s+([^\s#;]+)\s+(\d+)(?:\s+(tcp|udp)\S*)?",
    re.IGNORECASE | re.MULTILINE,
)
PROTO_RE = re.compile(r"^\s*proto\s+(tcp|udp)\S*", re.IGNORECASE | re.MULTILINE)
TLS_KEY_RE = re.compile(
    r"^\s*(?:tls-auth|tls-crypt|<tls-auth>|<tls-crypt>)",
    re.IGNORECASE | re.MULTILINE,
)

_dns_cache = {}
_dns_lock = threading.Lock()


def normalize_country_code(cc: str) -> str:
    """অবৈধ বা UN কান্ট্রি কোডকে নিরাপদভাবে XX হিসেবে নরমালাইজ করে।"""
    if not cc or not isinstance(cc, str):
        return "XX"
    cleaned = cc.strip().upper()
    if len(cleaned) != 2 or not cleaned.isalpha() or cleaned in INVALID_COUNTRY_CODES:
        return "XX"
    return cleaned


def country_code_to_emoji(cc: str) -> str:
    """US -> 🇺🇸 ফ্ল্যাগ ইমোজি তৈরি করে।"""
    cleaned = normalize_country_code(cc)
    if cleaned == "XX":
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in cleaned)


def country_code_to_flag_url(cc: str) -> str:
    """কান্ট্রি কোড থেকে FlagCDN PNG লিংক তৈরি করে।"""
    cleaned = normalize_country_code(cc)
    if cleaned == "XX":
        return ""
    return f"https://flagcdn.com/w80/{cleaned.lower()}.png"


def make_server_id(ip: str, port: int, proto: str, source: str = "vpngate") -> str:
    """প্রতিটি সার্ভারের জন্য ইউনিক ও ফাইল-নিরাপদ ID তৈরি করে।"""
    endpoint_id = f"{ip.replace('.', '_')}_{port}_{proto}"
    source_key = re.sub(r"[^a-z0-9]+", "", str(source).lower())
    return endpoint_id if source_key == "vpngate" else f"{source_key}_{endpoint_id}"



NON_PUBLIC_IPV4_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def is_routable_ipv4(host: str) -> bool:
    """Return False for private, loopback, link-local, CGNAT, multicast, or reserved IPv4."""
    if not is_valid_ipv4(host):
        return False
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return not any(addr in net for net in NON_PUBLIC_IPV4_NETWORKS)


def is_valid_ipv4(host: str) -> bool:
    match = IPV4_RE.match(host)
    if not match:
        return False
    return all(0 <= int(part) <= 255 for part in match.groups())


def resolve_host(host: str):
    """IPv4 হলে সরাসরি রিটার্ন করে, আর ডোমেইন নেম হলে DNS রিজলভ করে পাবলিক IPv4 বের করে।"""
    if is_valid_ipv4(host):
        return host if is_routable_ipv4(host) else None
    with _dns_lock:
        if host in _dns_cache:
            return _dns_cache[host]
    try:
        resolved_ip = socket.gethostbyname(host)
        if not is_routable_ipv4(resolved_ip):
            resolved_ip = None
    except Exception:
        resolved_ip = None
    with _dns_lock:
        _dns_cache[host] = resolved_ip
    return resolved_ip


def pin_remote_ip(ovpn_text: str, ip: str, port: int) -> str:
    """Rewrite remote lines to the validated IPv4 address to prevent DNS rebinding."""
    out = []
    pinned = False
    for raw_line in ovpn_text.splitlines():
        stripped = raw_line.strip()
        m = re.match(r"^(?:--)?remote\s+([^\s#;]+)\s+(\d+)(?:\s+(tcp\S*|udp\S*))?", stripped, re.IGNORECASE)
        if m:
            if not pinned:
                proto_part = f" {m.group(3).lower()}" if m.group(3) else ""
                out.append(f"remote {ip} {port}{proto_part}")
                pinned = True
            continue
        out.append(raw_line)
    return "\n".join(out).rstrip() + "\n"


def extract_server_endpoint(ovpn_text: str):
    """OVPN কনফিগ থেকে IP/Hostname, পোর্ট, প্রোটোকল (tcp/udp) এবং TLS-key ফ্ল্যাগ বের করে।"""
    match = REMOTE_RE.search(ovpn_text)
    if not match:
        return None, None, None, False

    raw_host = match.group(1).strip()
    try:
        port = int(match.group(2))
    except ValueError:
        return None, None, None, False

    if not (1 <= port <= 65535):
        return None, None, None, False

    ip = resolve_host(raw_host)
    if not ip:
        return None, None, None, False

    proto = match.group(3).lower() if match.group(3) else None
    if not proto:
        proto_match = PROTO_RE.search(ovpn_text)
        proto = proto_match.group(1).lower() if proto_match else "udp"

    has_tls_key = bool(TLS_KEY_RE.search(ovpn_text))
    return ip, port, proto, has_tls_key


def check_tcp_health(ip: str, port: int, has_tls_key: bool = False):
    """Check TCP reachability; TLS-keyed listeners cannot answer unauthenticated probes."""
    start_time = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=HEALTH_CHECK_TIMEOUT) as sock:
            # TCP connect duration is the network RTT measurement. Do not
            # include OpenVPN server-side control-channel processing latency.
            connect_ping_ms = max(1, int((time.monotonic() - start_time) * 1000))
            if has_tls_key:
                return True, connect_ping_ms
            sock.settimeout(HEALTH_CHECK_TIMEOUT)
            # TCP transport frames each OpenVPN packet with a 2-byte network-order length.
            # P_CONTROL_HARD_RESET_CLIENT_V2: opcode=7 (0x38), 8B session_id, 1B ack_len=0, 4B packet_id=0.
            session_id = os.urandom(8)
            packet = b"\x38" + session_id + b"\x00" + (0).to_bytes(4, "big")
            sock.sendall(len(packet).to_bytes(2, "big") + packet)

            header = b""
            while len(header) < 2:
                chunk = sock.recv(2 - len(header))
                if not chunk:
                    return False, None
                header += chunk

            response_length = int.from_bytes(header, "big")
            if response_length < 1 or response_length > 4096:
                return False, None

            response = b""
            while len(response) < response_length:
                chunk = sock.recv(response_length - len(response))
                if not chunk:
                    return False, None
                response += chunk

            # Server hard-reset or control packet: evidence of an OpenVPN listener.
            opcode = (response[0] >> 3) & 0x1F
            if opcode not in (4, 8):
                return False, None

            return True, connect_ping_ms
    except Exception:
        return False, None



def check_udp_health(ip: str, port: int, has_tls_key: bool = False):
    """Check UDP reachability without treating a successful send as a response."""
    if has_tls_key:
        # TLS-keyed UDP listeners silently drop unauthenticated probes; use companion TCP
        # connect only for initial RTT measurement and rely on E2E tunnel verification.
        return check_tcp_health(ip, port, has_tls_key=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(min(HEALTH_CHECK_TIMEOUT, 1.5))
    try:
        sock.connect((ip, port))
        session_id = os.urandom(8)
        for attempt in range(3):
            start_time = time.monotonic()
            # Initial HARD_RESET_CLIENT_V2 uses message_packet_id = 0.
            probe_packet = b"\x38" + session_id + b"\x00" + (0).to_bytes(4, "big")
            try:
                sock.send(probe_packet)
                data = sock.recv(2048)
                if data and ((data[0] >> 3) & 0x1F) in (4, 8):
                    ping_ms = max(1, int((time.monotonic() - start_time) * 1000))
                    return True, ping_ms
            except socket.timeout:
                if attempt < 2:
                    continue
                return False, None
            except ConnectionRefusedError:
                return False, None
    except Exception:
        return False, None
    finally:
        sock.close()
    return False, None

def check_server_health(ip: str, port: int, proto: str, has_tls_key: bool = False):
    if proto == "tcp":
        return check_tcp_health(ip, port, has_tls_key=has_tls_key)
    return check_udp_health(ip, port, has_tls_key=has_tls_key)


GEO_URL = "http://ip-api.com/batch"  # free tier is HTTP only; HTTPS needs the paid plan
GEO_FIELDS = (
    "status,message,query,continent,continentCode,country,countryCode,"
    "region,regionName,city,lat,lon,timezone,offset,isp,org,as,asname,"
    "mobile,proxy,hosting"
)
GEO_BATCH_SIZE = 100
GEO_MAX_RETRIES = int(os.environ.get("GEO_MAX_RETRIES", "4"))
# Free batch limit is 15 requests/minute per IP, so never go faster than one per 4s.
GEO_MIN_INTERVAL = float(os.environ.get("GEO_MIN_INTERVAL", "4.2"))


def _header_int(headers, name, default):
    try:
        return int(headers.get(name, default))
    except (TypeError, ValueError):
        return default


def post_geo_batch(payload: list):
    """POST one batch to ip-api. Retries on 429/network errors. Returns (rows, headers) or (None, {})."""
    for attempt in range(GEO_MAX_RETRIES):
        try:
            res = requests.post(GEO_URL, params={"fields": GEO_FIELDS}, json=payload, timeout=20)
        except requests.RequestException as exc:
            print(f"GeoIP request error (attempt {attempt + 1}): {exc}")
            time.sleep(2 * (attempt + 1))
            continue
        if res.status_code == 429:
            wait_sec = min(_header_int(res.headers, "X-Ttl", 5) + 1, 65)
            print(f"GeoIP rate limited; waiting {wait_sec}s (attempt {attempt + 1})")
            time.sleep(wait_sec)
            continue
        if res.status_code != 200:
            print(f"GeoIP HTTP {res.status_code} (attempt {attempt + 1})")
            time.sleep(2 * (attempt + 1))
            continue
        try:
            rows = res.json()
        except ValueError:
            print("GeoIP returned invalid JSON")
            continue
        if isinstance(rows, list):
            return rows, res.headers
    return None, {}


def _clean_geo_str(val, max_len: int = 120):
    if not isinstance(val, str):
        return None
    cleaned = re.sub(r"[\x00-\x1f\x7f<>|`]+", " ", val).strip()
    if not cleaned:
        return None
    return cleaned[:max_len]


def _clean_geo_float(val, lo: float, hi: float):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    if not (lo <= f <= hi):
        return None
    return f


def _clean_geo_offset(val):
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if not (-50400 <= val <= 50400):
        return None
    return val


def apply_geo(server: dict, geo: dict) -> None:
    """Copy a validated ip-api row onto a server record. Missing/invalid values stay None."""
    cc = normalize_country_code(geo.get("countryCode", ""))
    continent_code = _clean_geo_str(geo.get("continentCode"), 4)
    if not continent_code or len(continent_code) != 2 or not continent_code.isalpha():
        continent_code = server.get("continent_code", "XX")
    else:
        continent_code = continent_code.upper()
    server["country"] = _clean_geo_str(geo.get("country"), 80) or server.get("country") or "Unknown"
    server["country_code"] = cc
    server["continent"] = _clean_geo_str(geo.get("continent"), 40) or server.get("continent", "Unknown")
    server["continent_code"] = continent_code
    server["flag_emoji"] = country_code_to_emoji(cc)
    server["flag_url"] = country_code_to_flag_url(cc)
    server["region"] = _clean_geo_str(geo.get("region"), 32)
    server["region_name"] = _clean_geo_str(geo.get("regionName"), 80)
    server["city"] = _clean_geo_str(geo.get("city"), 80)
    server["latitude"] = _clean_geo_float(geo.get("lat"), -90.0, 90.0)
    server["longitude"] = _clean_geo_float(geo.get("lon"), -180.0, 180.0)
    server["timezone"] = _clean_geo_str(geo.get("timezone"), 64)
    server["utc_offset_seconds"] = _clean_geo_offset(geo.get("offset"))
    server["isp"] = _clean_geo_str(geo.get("isp"), 120) or "Unknown"
    server["org"] = _clean_geo_str(geo.get("org"), 120)
    server["asn"] = _clean_geo_str(geo.get("as"), 120)
    server["as_name"] = _clean_geo_str(geo.get("asname"), 120)
    server["mobile"] = geo.get("mobile") if isinstance(geo.get("mobile"), bool) else None
    server["proxy"] = geo.get("proxy") if isinstance(geo.get("proxy"), bool) else None
    server["hosting"] = geo.get("hosting") if isinstance(geo.get("hosting"), bool) else None
    server["geo_ok"] = True
    server["geo_source"] = "ip-api.com"


def enrich_with_geoip(servers: list):
    """Batch GeoIP lookup: country, region, city, timezone, ISP/org/ASN, mobile, proxy(VPN/Tor), hosting."""
    last_request = 0.0
    failed = 0
    for i in range(0, len(servers), GEO_BATCH_SIZE):
        batch = servers[i:i + GEO_BATCH_SIZE]
        payload = [{"query": s["ip"], "fields": GEO_FIELDS} for s in batch]

        gap = GEO_MIN_INTERVAL - (time.monotonic() - last_request)
        if last_request and gap > 0:
            time.sleep(gap)
        rows, headers = post_geo_batch(payload)
        last_request = time.monotonic()

        if rows is None:
            failed += len(batch)
            print(f"GeoIP batch {i // GEO_BATCH_SIZE + 1} failed; {len(batch)} servers keep empty geo fields.")
            continue

        by_query = {row.get("query"): row for row in rows if isinstance(row, dict)}
        for server in batch:
            geo = by_query.get(server["ip"])
            if geo and geo.get("status") == "success":
                apply_geo(server, geo)
            else:
                failed += 1
                reason = (geo or {}).get("message", "no row returned")
                print(f"GeoIP miss for {server['ip']}: {reason}")

        if _header_int(headers, "X-Rl", 1) <= 0:
            time.sleep(min(_header_int(headers, "X-Ttl", 5) + 1, 65))

    print(f"GeoIP done: {len(servers) - failed}/{len(servers)} resolved.")


def patch_ovpn_config(ovpn_text: str, requires_auth: bool) -> str:
    """Normalize third-party profiles with a strict directive allowlist."""
    # data-ciphers-fallback accepts exactly one cipher (unlike data-ciphers).
    # Preserve a supported legacy cipher declared by the original server profile.
    declared_cipher = re.search(r"(?im)^\s*(?:--)?cipher\s+([A-Za-z0-9-]+)", ovpn_text)
    fallback_cipher = (
        declared_cipher.group(1).upper()
        if declared_cipher and declared_cipher.group(1).upper() in {"AES-256-CBC", "AES-128-CBC"}
        else "AES-256-CBC"
    )
    sanitized, reason = _sanitize_ovpn_allowlist(
        ovpn_text,
        allow_auth_user_pass=False,
        allow_redirect_gateway=True,
        allow_pull_filter=True,
        enforce_tls_12=True,
        reject_non_public_ip=False,
    )
    if sanitized is None:
        raise ValueError(reason or "Unsupported OpenVPN profile")

    output = []
    seen = set()
    for raw_line in sanitized.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        directive = parts[0].lower()
        if directive in {"data-ciphers", "data-ciphers-fallback"}:
            if directive not in seen:
                value = (
                    "AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC:CHACHA20-POLY1305"
                    if directive == "data-ciphers"
                    else fallback_cipher
                )
                output.append(f"{directive} {value}")
                seen.add(directive)
            continue
        output.append(raw_line)
        seen.add(directive)

    required = [
        ("data-ciphers", "data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC:CHACHA20-POLY1305"),
        ("data-ciphers-fallback", f"data-ciphers-fallback {fallback_cipher}"),
        ("pull-filter-route-ipv6", 'pull-filter ignore "route-ipv6"'),
        ("pull-filter-ifconfig-ipv6", 'pull-filter ignore "ifconfig-ipv6"'),
        ("pull-filter-dhcp-dns", 'pull-filter ignore "dhcp-option DNS"'),
    ] + [
        (f"dhcp-option-dns-{ip}", f"dhcp-option DNS {ip}") for ip in FILTERING_DNS_SERVERS
    ] + [
        ("persist-key", "persist-key"),
        ("persist-tun", "persist-tun"),
    ]
    existing = set()
    for line in output:
        value = line.strip().lower()
        if value.startswith("pull-filter ignore") and "route-ipv6" in value:
            existing.add("pull-filter-route-ipv6")
        elif value.startswith("pull-filter ignore") and "ifconfig-ipv6" in value:
            existing.add("pull-filter-ifconfig-ipv6")
        elif value == 'pull-filter ignore "dhcp-option dns"':
            existing.add("pull-filter-dhcp-dns")
        elif value.startswith("dhcp-option dns "):
            existing.add("dhcp-option-dns-" + value.split()[-1])
        elif value in {"persist-key", "persist-tun"}:
            existing.add(value)
    for key, line in required:
        if key not in existing and key not in seen:
            output.append(line)
    if requires_auth:
        output.append("auth-user-pass")
    return "\n".join(output).rstrip() + "\n"

def fetch_vpngate():
    candidates = []
    try:
        res = requests.get("https://www.vpngate.net/api/iphone/", headers=HEADERS, timeout=20)
        res.raise_for_status()
        lines = res.text.splitlines()
        if len(lines) < 3:
            return candidates
        csv_data = "\n".join(lines[2:])
        reader = csv.reader(StringIO(csv_data))
        for row in reader:
            if len(row) < 15 or not row[14]:
                continue
            try:
                ovpn_text = base64.b64decode(row[14]).decode("utf-8", errors="ignore")
                try:
                    speed_mbps = round(float(row[4]) / 1_000_000, 2)
                    if speed_mbps < 0: speed_mbps = 0.0
                except (TypeError, ValueError, IndexError):
                    speed_mbps = 0.0
                candidates.append({
                    "speed_mbps": speed_mbps,
                    "ovpn_text": ovpn_text,
                    "country": row[5] or "Unknown",
                    "country_code": normalize_country_code(row[6]),
                    "source": "VPNGate",
                    "username": "vpn",
                    "password": "vpn",
                    "requires_auth": True,
                })
            except Exception:
                continue
    except Exception as e:
        print(f"VPNGate Error: {e}")
    return candidates




def fetch_leap_provider(provider_name: str, provider_url: str, source_slug: str):
    """Discover a LEAP provider dynamically and build Android-compatible OpenVPN profiles."""
    candidates = []
    try:
        try:
            provider_response = requests.get(provider_url, headers=HEADERS, timeout=(8, 20))
            provider_response.raise_for_status()
            provider = provider_response.json()
        except Exception:
            raise

        api_uri = str(provider["api_uri"]).rstrip("/")
        api_version = str(provider.get("api_version", "3") or "3").strip("/")
        ca_cert_uri = str(provider["ca_cert_uri"])
        if not api_uri.startswith("https://") or not ca_cert_uri.startswith("https://"):
            raise ValueError(f"{provider_name} provider.json contains a non-HTTPS API or CA URL")

        ca_response = requests.get(ca_cert_uri, headers=HEADERS, timeout=(8, 25))
        ca_response.raise_for_status()
        ca_pem = ca_response.text.strip()
        if "-----BEGIN CERTIFICATE-----" not in ca_pem:
            raise ValueError(f"{provider_name} CA endpoint did not return a PEM certificate")

        # The provider CA is embedded in each generated OpenVPN profile.

        api_root = f"{api_uri}/{api_version}"
        gateways_response = requests.get(
            f"{api_root}/config/eip-service.json",
            headers=HEADERS, timeout=(8, 30), verify=True,
        )
        gateways_response.raise_for_status()
        service = gateways_response.json()
        gateways = service.get("gateways", [])
        if not isinstance(gateways, list) or not gateways:
            raise ValueError(f"{provider_name} API returned no gateways")

        # Request one shared client credential bundle per provider, not per gateway.
        cert_response = requests.get(
            f"{api_root}/cert", headers=HEADERS, timeout=(8, 30), verify=True,
        )
        cert_response.raise_for_status()
        cert_bundle = cert_response.text
        cert_match = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            cert_bundle, re.S,
        )
        key_match = re.search(
            r"-----BEGIN (?:PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----.*?"
            r"-----END (?:PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----",
            cert_bundle, re.S,
        )
        if not cert_match or not key_match:
            raise ValueError(
                f"{provider_name} /cert response lacks a PEM certificate or supported private key"
            )
        client_cert = cert_match.group(0).strip()
        client_key = key_match.group(0).strip()

        locations = service.get("locations", {}) or {}
        openvpn_options = service.get("openvpn_configuration", {}) or {}
        if not isinstance(openvpn_options, dict):
            raise ValueError(f"{provider_name} openvpn_configuration is not an object")

        for gateway in gateways:
            capabilities = gateway.get("capabilities", {}) or {}
            transports = capabilities.get("transport", []) or []
            openvpn_transports = [item for item in transports if str(item.get("type", "")).lower() == "openvpn"]
            # Keep one usable transport for EACH advertised protocol. The old
            # UDP-first selection silently discarded TCP when a gateway offered both.
            selected_transports = {}
            for preferred_proto in ("udp", "tcp"):
                for item in openvpn_transports:
                    values = item.get("protocols") or [item.get("protocol", "")]
                    protocols = [str(value).lower() for value in values]
                    if preferred_proto not in protocols:
                        continue
                    ports = item.get("ports", []) or []
                    ports = ports if isinstance(ports, list) else [ports]
                    valid_ports = []
                    for value in ports:
                        try:
                            port = int(value)
                            if 1 <= port <= 65535:
                                valid_ports.append(port)
                        except (TypeError, ValueError):
                            continue
                    if valid_ports:
                        selected_transports[preferred_proto] = {
                            "type": "openvpn",
                            "protocols": [preferred_proto],
                            "ports": valid_ports,
                        }
                        break
            transports = list(selected_transports.values())
            for transport in transports:
                if str(transport.get("type", "")).lower() != "openvpn":
                    continue

                protocols = [
                    str(proto).lower()
                    for proto in (transport.get("protocols") or [])
                    if str(proto).lower() in {"udp", "tcp"}
                ]
                if not protocols:
                    protocol_value = str(transport.get("protocol", "")).lower()
                    if protocol_value in {"udp", "tcp"}:
                        protocols = [protocol_value]
                if not protocols:
                    continue

                # One endpoint per gateway: UDP is preferred, TCP is the fallback.
                proto = "udp" if "udp" in protocols else "tcp"
                ports = transport.get("ports", []) or []
                if isinstance(ports, (int, str)):
                    ports = [ports]
                valid_ports = []
                for raw_port in ports:
                    try:
                        port = int(raw_port)
                        if 1 <= port <= 65535:
                            valid_ports.append(port)
                    except (TypeError, ValueError):
                        continue
                if not valid_ports:
                    continue

                host = gateway.get("ip_address") or gateway.get("host")
                if not host:
                    continue
                location = gateway.get("location") or "Unknown"
                location_info = locations.get(location, {}) if isinstance(locations, dict) else {}
                country = str(location_info.get("name") or location or "Unknown").strip() or "Unknown"
                country_code = normalize_country_code(location_info.get("country_code"))

                lines = [
                    "client", "dev tun",
                    f"proto {proto}-client" if proto == "tcp" else "proto udp",
                    f"remote {host} {valid_ports[0]}",
                    "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
                    "remote-cert-tls server", "auth-nocache",
                ]
                for option, value in openvpn_options.items():
                    name = str(option).strip().lower().replace("_", "-")
                    if not name or name in {
                        "client", "dev", "proto", "remote", "auth-user-pass",
                        "script-security", "up", "down", "ca", "cert", "key",
                        "resolv-retry", "nobind", "persist-key", "persist-tun",
                        "remote-cert-tls", "auth-nocache",
                    }:
                        continue
                    if isinstance(value, bool):
                        if value:
                            lines.append(name)
                    elif isinstance(value, (list, tuple)):
                        for option_value in value:
                            if option_value is not None and str(option_value).strip():
                                lines.append(f"{name} {option_value}")
                    elif value is not None and str(value).strip():
                        lines.append(f"{name} {value}")

                lines.extend([
                    "<ca>", ca_pem, "</ca>",
                    "<cert>", client_cert, "</cert>",
                    "<key>", client_key, "</key>",
                ])
                candidates.append({
                    "ovpn_text": "\n".join(lines) + "\n",
                    "country": country,
                    "country_code": country_code,
                    "source": source_slug,
                    "username": "",
                    "password": "",
                    "requires_auth": False,
                    "publishable": True,
                })
                # Continue so a gateway advertising both protocols emits both profiles.

        print(f"{provider_name}: collected {len(candidates)} OpenVPN gateway profiles")
    except Exception as exc:
        print(f"{provider_name} Error: {exc}")
    return candidates


def fetch_riseup():
    return fetch_leap_provider(
        "RiseupVPN", "https://riseup.net/provider.json", "riseup"
    )


MAX_OVPN_BYTES = 256 * 1024


# Third-party scraped GitHub .ovpn repositories were removed (H-05).
# Only approved first-party sources (VPNGate and RiseupVPN) are collected and published.

def install_openvpn_client():
    """Install OpenVPN on an ephemeral CI runner if it is not already available."""
    if all(shutil.which(binary) for binary in ("openvpn", "ip", "curl")):
        return True
    if not shutil.which("sudo") or not shutil.which("apt-get"):
        print("VPN E2E skipped: OpenVPN CLI is unavailable on this runner.")
        return False
    try:
        update = subprocess.run(
            ["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq"],
            capture_output=True, text=True, timeout=120,
        )
        if update.returncode != 0:
            print("VPN E2E skipped: package index update failed.")
            return False
        install = subprocess.run(
            ["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-qq", "openvpn", "curl", "iproute2"],
            capture_output=True, text=True, timeout=180,
        )
        if install.returncode != 0 or not all(shutil.which(x) for x in ("openvpn", "ip", "curl")):
            print("VPN E2E skipped: OpenVPN client installation failed.")
            return False
        return True
    except Exception as exc:
        print(f"VPN E2E skipped: could not prepare OpenVPN client ({exc}).")
        return False


ALLOWED_INLINE_CRYPTO_TAGS = frozenset({
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs",
})

ALLOWED_CIPHERS = frozenset({
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305",
    "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
    "AES-128-CFB", "AES-256-CFB", "AES-128-OFB", "AES-256-OFB",
})

ALLOWED_AUTH_DIGESTS = frozenset({
    "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
})

ALLOWED_PROTOS = frozenset({
    "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6",
    "tcp-client", "tcp4-client", "tcp6-client",
})

SAFE_OVPN_NO_ARG_DIRECTIVES = frozenset({
    "client", "tls-client", "nobind", "persist-key", "persist-tun",
    "auth-nocache", "float", "fast-io", "remote-random",
    "mute-replay-warnings", "tls-exit", "pull",
})

SAFE_OVPN_INT_DIRECTIVES = frozenset({
    "verb", "mute", "tun-mtu", "mssfix", "fragment", "ping",
    "ping-restart", "ping-exit", "reneg-sec", "hand-window",
    "connect-retry-max", "connect-timeout", "explicit-exit-notify",
    "rcvbuf", "sndbuf", "inactive", "key-direction",
})

SAFE_CRYPTO_LINE_RE = re.compile(
    r"^(?:-----BEGIN [A-Z0-9 ]+-----|-----END [A-Z0-9 ]+-----|"
    r"[A-Za-z0-9+/=]{1,256}|[0-9a-fA-F]{1,128}|"
    r"(?:Proc-Type|DEK-Info):\s*[A-Za-z0-9,._ -]+|"
    r"#.*|\s*)$"
)

SAFE_TLS_CIPHER_RE = re.compile(r"^[A-Za-z0-9:_@+-]{3,512}$")
SAFE_X509_NAME_RE = re.compile(r"^[A-Za-z0-9._:=/* -]{1,256}$")


def is_public_ipv4(host: str) -> bool:
    """Return True only for globally routable public IPv4 addresses."""
    if not host or not isinstance(host, str):
        return False
    try:
        addr = ipaddress.IPv4Address(host.strip())
    except ValueError:
        return False
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
        and addr not in cgnat
    )


def _normalize_directive(token: str) -> str:
    d = token.strip().lower()
    if d.startswith("--"):
        d = d[2:]
    return d


def _is_safe_inline_crypto_line(line: str) -> bool:
    return bool(SAFE_CRYPTO_LINE_RE.match(line.strip()))


def _sanitize_ovpn_allowlist(
    ovpn_text: str,
    *,
    allow_auth_user_pass: bool,
    allow_redirect_gateway: bool,
    allow_pull_filter: bool,
    pinned_ip: str = None,
    pinned_port: int = None,
    pinned_proto: str = None,
    enforce_tls_12: bool = False,
    reject_non_public_ip: bool = True,
):
    """Strict allowlist sanitizer shared by E2E testing and published profile patching."""
    output = []
    in_block = None
    keep_block = False
    block_lines = []
    remote_emitted = False

    for raw_line in ovpn_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw_line.strip()
        if in_block is not None:
            close_match = re.match(r"^</([A-Za-z0-9_-]+)>$", stripped)
            if close_match and close_match.group(1).lower() == in_block:
                if keep_block:
                    block_lines.append(f"</{in_block}>")
                    output.extend(block_lines)
                in_block = None
                keep_block = False
                block_lines = []
            elif keep_block:
                if _is_safe_inline_crypto_line(stripped):
                    block_lines.append(stripped)
            continue

        if not stripped or stripped.startswith(("#", ";")):
            continue

        open_match = re.match(r"^<([A-Za-z0-9_-]+)>$", stripped)
        if open_match:
            tag = open_match.group(1).lower()
            in_block = tag
            keep_block = tag in ALLOWED_INLINE_CRYPTO_TAGS
            block_lines = [f"<{tag}>"] if keep_block else []
            continue

        if re.match(r"^</([A-Za-z0-9_-]+)>$", stripped):
            continue

        tokens = stripped.split()
        if not tokens:
            continue
        directive = _normalize_directive(tokens[0])
        args = tokens[1:]

        if directive == "dev":
            if not args:
                continue
            dev_val = args[0].lower()
            if dev_val.startswith("tap"):
                return None, "TAP profiles are not supported"
            if re.fullmatch(r"tun\d*", dev_val):
                output.append(f"dev {dev_val}")
            continue

        if directive == "dev-type":
            if args and args[0].lower() == "tun":
                output.append("dev-type tun")
            elif args and args[0].lower() == "tap":
                return None, "TAP profiles are not supported"
            continue

        if directive == "proto":
            if args and args[0].lower() in ALLOWED_PROTOS:
                proto_val = args[0].lower()
                if pinned_proto:
                    proto_val = "tcp-client" if pinned_proto == "tcp" else "udp"
                output.append(f"proto {proto_val}")
            continue

        if directive == "remote":
            if pinned_ip and pinned_port:
                if reject_non_public_ip and not is_public_ipv4(pinned_ip):
                    return None, "remote endpoint is not a public IPv4 address"
                if not remote_emitted:
                    if pinned_proto in {"tcp", "udp"}:
                        output.append(f"remote {pinned_ip} {pinned_port} {pinned_proto}")
                    else:
                        output.append(f"remote {pinned_ip} {pinned_port}")
                    remote_emitted = True
                continue
            if len(args) >= 2 and args[1].isdigit():
                port_num = int(args[1])
                host_val = args[0]
                if 1 <= port_num <= 65535 and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host_val):
                    if reject_non_public_ip and is_valid_ipv4(host_val) and not is_public_ipv4(host_val):
                        return None, "remote endpoint is not a public IPv4 address"
                    proto_suffix = (
                        f" {args[2].lower()}"
                        if len(args) >= 3 and args[2].lower() in ALLOWED_PROTOS
                        else ""
                    )
                    output.append(f"remote {host_val} {port_num}{proto_suffix}")
                    remote_emitted = True
            continue

        if directive in SAFE_OVPN_NO_ARG_DIRECTIVES:
            if not args:
                output.append(directive)
            continue

        if directive == "resolv-retry":
            if len(args) == 1 and (args[0].lower() == "infinite" or (args[0].isdigit() and int(args[0]) <= 3600)):
                output.append(f"resolv-retry {args[0].lower()}")
            continue

        if directive == "keepalive":
            if len(args) == 2 and all(a.isdigit() and 1 <= int(a) <= 3600 for a in args):
                output.append(f"keepalive {args[0]} {args[1]}")
            continue

        if directive == "connect-retry":
            if 1 <= len(args) <= 2 and all(a.isdigit() and 1 <= int(a) <= 300 for a in args):
                output.append("connect-retry " + " ".join(args))
            continue

        if directive in SAFE_OVPN_INT_DIRECTIVES:
            if len(args) == 1 and args[0].isdigit():
                val = int(args[0])
                if directive == "key-direction" and val not in (0, 1):
                    continue
                if val <= 10_000_000:
                    output.append(f"{directive} {val}")
            continue

        if directive == "cipher":
            if len(args) == 1 and args[0].upper() in ALLOWED_CIPHERS:
                output.append(f"cipher {args[0].upper()}")
            continue

        if directive == "data-ciphers":
            if len(args) == 1:
                ciphers = [c.upper() for c in args[0].split(":") if c.upper() in ALLOWED_CIPHERS]
                if ciphers:
                    output.append("data-ciphers " + ":".join(ciphers))
            continue

        if directive == "data-ciphers-fallback":
            if len(args) == 1 and args[0].upper() in ALLOWED_CIPHERS:
                output.append(f"data-ciphers-fallback {args[0].upper()}")
            continue

        if directive == "auth":
            if len(args) == 1 and args[0].upper() in ALLOWED_AUTH_DIGESTS:
                output.append(f"auth {args[0].upper()}")
            continue

        if directive == "remote-cert-tls":
            if len(args) == 1 and args[0].lower() == "server":
                output.append("remote-cert-tls server")
            continue

        if directive == "tls-version-min":
            if len(args) == 1 and args[0] in {"1.2", "1.3"}:
                output.append(f"tls-version-min {args[0]}")
            elif len(args) == 1 and args[0] in {"1.0", "1.1"} and not enforce_tls_12:
                output.append(f"tls-version-min {args[0]}")
            continue

        if directive == "tls-version-max":
            if len(args) == 1 and args[0] in {"1.2", "1.3"}:
                output.append(f"tls-version-max {args[0]}")
            continue

        if directive in {"tls-cipher", "tls-ciphersuites"}:
            if len(args) == 1 and SAFE_TLS_CIPHER_RE.match(args[0]):
                output.append(f"{directive} {args[0]}")
            continue

        if directive == "verify-x509-name":
            joined = " ".join(args)
            if args and SAFE_X509_NAME_RE.match(joined):
                output.append(f"verify-x509-name {joined}")
            continue

        if directive == "auth-user-pass":
            # Only bare directive is ever allowed; never allow a file path argument.
            if allow_auth_user_pass and not args:
                output.append("auth-user-pass")
            continue

        if directive == "redirect-gateway" and allow_redirect_gateway:
            safe_flags = [a.lower() for a in args if a.lower() in {"def1", "bypass-dhcp", "autolocal", "local"}]
            output.append(("redirect-gateway " + " ".join(safe_flags)).strip())
            continue

        if directive == "pull-filter" and allow_pull_filter:
            lowered = stripped.lower()
            if lowered in {
                'pull-filter ignore "route-ipv6"',
                'pull-filter ignore "ifconfig-ipv6"',
                'pull-filter ignore "dhcp-option dns"',
            }:
                output.append(stripped)
            continue

        # Everything else is dropped by the strict allowlist.

    if pinned_ip and pinned_port and not remote_emitted:
        if not is_public_ipv4(pinned_ip):
            return None, "remote endpoint is not a public IPv4 address"
        output.append(f"remote {pinned_ip} {pinned_port}")

    return "\n".join(output) + "\n", None


def make_safe_test_profile(ovpn_text: str, pinned_ip: str = None, pinned_port: int = None, pinned_proto: str = None):
    """Build an isolated E2E test profile using a strict directive allowlist."""
    cleaned, reason = _sanitize_ovpn_allowlist(
        ovpn_text,
        allow_auth_user_pass=False,
        allow_redirect_gateway=False,
        allow_pull_filter=False,
        pinned_ip=pinned_ip,
        pinned_port=pinned_port,
        pinned_proto=pinned_proto,
        enforce_tls_12=False,
    )
    if cleaned is None:
        return None, reason

    overrides = [
        "",
        "# OneVPN isolated end-to-end test overrides",
        "route-nopull",
        "script-security 0",
        "auth-nocache",
        "nobind",
        "persist-key",
        "persist-tun",
        "verb 3",
    ]
    return cleaned.rstrip() + "\n" + "\n".join(overrides) + "\n", None


def run_openvpn_end_to_end(item: dict):
    """Establish a real tunnel and verify HTTPS egress without changing the default route."""
    pinned_ip = item.get("ip")
    pinned_port = item.get("port")
    if pinned_ip and not is_public_ipv4(pinned_ip):
        return False, "endpoint IP is not a public IPv4 address"
    profile, reason = make_safe_test_profile(
        item["_ovpn_text"],
        pinned_ip=pinned_ip,
        pinned_port=pinned_port,
        pinned_proto=item.get("protocol"),
    )
    if not profile:
        return False, reason
    needs_auth = bool(re.search(
        r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)|<auth-user-pass>",
        item["_ovpn_text"],
    ))
    username = str(item.get("username") or "")
    password = str(item.get("password") or "")
    if needs_auth and (not username or not password):
        return False, "profile requires credentials that are not available"
    if not os.path.exists("/dev/net/tun"):
        return False, "runner has no /dev/net/tun device"

    safe_env = {
        "PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        "LANG": "C.UTF-8",
    }

    with tempfile.TemporaryDirectory(prefix="onevpn-e2e-") as temp_dir:
        config_path = os.path.join(temp_dir, "test.ovpn")
        if needs_auth:
            auth_path = os.path.join(temp_dir, "auth.txt")
            with open(auth_path, "w", encoding="utf-8") as auth_file:
                auth_file.write(username + "\n" + password + "\n")
            os.chmod(auth_path, 0o600)
            profile += f"auth-user-pass {auth_path}\n"
        log_path = os.path.join(temp_dir, "openvpn.log")
        pid_path = os.path.join(temp_dir, "openvpn.pid")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(profile)
        os.chmod(config_path, 0o600)
        # Pre-create log and PID files owned by the runner user inside the 0o700 temp dir.
        with open(log_path, "w", encoding="utf-8"):
            pass
        os.chmod(log_path, 0o644)
        with open(pid_path, "w", encoding="utf-8"):
            pass
        os.chmod(pid_path, 0o644)

        process = None
        route_ip = None
        route_added = False
        rule_added = False
        slot_id = getattr(_E2E_THREAD_LOCAL, "slot_id", None)
        isolated_tun = f"tunovpn{slot_id}" if slot_id is not None else None
        table_id = str(120 + int(slot_id)) if slot_id is not None else None
        rule_pref = str(1000 + int(slot_id)) if slot_id is not None else None
        try:
            ovpn_cmd = [
                "sudo", "openvpn", "--config", config_path,
                "--route-nopull", "--script-security", "0",
                "--connect-retry-max", "1", "--connect-timeout", "10",
                "--verb", "3", "--log", log_path, "--writepid", pid_path,
            ]
            if isolated_tun:
                ovpn_cmd.extend(["--dev", isolated_tun, "--dev-type", "tun"])
            process = subprocess.Popen(
                ovpn_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=safe_env,
                start_new_session=True,
            )

            handshake_timeout = max(10.0, float(E2E_HANDSHAKE_TIMEOUT_SECONDS))
            deadline = time.monotonic() + handshake_timeout
            connected = False
            while time.monotonic() < deadline:
                if os.path.exists(log_path):
                    with open(log_path, "r", encoding="utf-8", errors="ignore") as handle:
                        log_text = handle.read()
                    if "Initialization Sequence Completed" in log_text:
                        connected = True
                        break
                    failure_markers = (
                        "AUTH_FAILED", "Exiting due to fatal error", "Options error",
                        "VERIFY ERROR", "TLS Error", "Connection refused",
                    )
                    if any(marker in log_text for marker in failure_markers):
                        log_tail = " | ".join(
                            line.strip() for line in log_text.splitlines()[-8:] if line.strip()
                        )
                        return False, "OpenVPN failed: " + (log_tail[-700:] or "unknown handshake/authentication error")
                if process.poll() is not None:
                    break
                time.sleep(0.3)

            if not connected:
                return False, f"OpenVPN tunnel did not initialize within {int(handshake_timeout)} seconds"

            if isolated_tun:
                links = subprocess.run(
                    ["ip", "-o", "link", "show", "dev", isolated_tun],
                    capture_output=True, text=True, timeout=5,
                )
                if links.returncode != 0 or isolated_tun not in links.stdout:
                    return False, f"OpenVPN connected but isolated TUN interface {isolated_tun} was not found"
                tun_device = isolated_tun
            else:
                links = subprocess.run(
                    ["ip", "-o", "link", "show"],
                    capture_output=True, text=True, timeout=5,
                )
                match = re.search(r"\d+:\s+(tun\d+):", links.stdout)
                if not match:
                    return False, "OpenVPN connected but no TUN interface was found"
                tun_device = match.group(1)

            route_ip = getattr(_E2E_THREAD_LOCAL, "egress_ip", None)
            if not route_ip:
                try:
                    route_ip = socket.gethostbyname("api.ipify.org")
                except OSError as exc:
                    return False, f"could not resolve api.ipify.org: {exc}"

            if isolated_tun and table_id and rule_pref:
                route_result = subprocess.run(
                    ["sudo", "ip", "route", "replace", f"{route_ip}/32", "dev", tun_device, "table", table_id],
                    capture_output=True, text=True, timeout=5,
                )
                if route_result.returncode != 0:
                    return False, "tunnel came up but isolated table route could not be added"
                route_added = True

                rule_result = subprocess.run(
                    ["sudo", "ip", "rule", "add", "oif", tun_device, "table", table_id, "pref", rule_pref],
                    capture_output=True, text=True, timeout=5,
                )
                if rule_result.returncode != 0:
                    return False, "tunnel came up but isolated oif policy rule could not be added"
                rule_added = True

                route_check = subprocess.run(
                    ["ip", "-4", "route", "get", route_ip, "oif", tun_device],
                    capture_output=True, text=True, timeout=5,
                )
            else:
                route_result = subprocess.run(
                    ["sudo", "ip", "route", "add", f"{route_ip}/32", "dev", tun_device],
                    capture_output=True, text=True, timeout=5,
                )
                if route_result.returncode != 0:
                    return False, "tunnel came up but an isolated egress route could not be added"
                route_added = True

                # Pin curl to the exact address routed above. Without --resolve,
                # curl performs a second DNS lookup which may return a different
                # address (for example, behind a CDN) that has no tunnel route.
                route_check = subprocess.run(
                    ["ip", "-4", "route", "get", route_ip],
                    capture_output=True, text=True, timeout=5,
                )

            if route_check.returncode != 0 or not re.search(
                rf"\bdev\s+{re.escape(tun_device)}\b", route_check.stdout
            ):
                route_detail = route_check.stdout.strip() or route_check.stderr.strip()
                return False, (
                    "isolated egress route does not resolve through the TUN interface"
                    + (f" ({route_detail[:180]})" if route_detail else "")
                )

            curl_cmd = (
                ["sudo", "curl", "-4", "--interface", tun_device]
                if isolated_tun
                else ["curl", "-4"]
            ) + [
                "--resolve", f"api.ipify.org:443:{route_ip}",
                "--noproxy", "*", "--fail", "--silent", "--show-error",
                "--connect-timeout", "8", "--max-time", "12",
                "https://api.ipify.org",
            ]
            egress = subprocess.run(
                curl_cmd,
                capture_output=True, text=True, timeout=15, env=safe_env,
            )
            if egress.returncode != 0:
                error_detail = (egress.stderr or egress.stdout).strip()
                return False, (
                    "tunnel route verified but pinned HTTPS egress failed"
                    + (f" (curl exit {egress.returncode}: {error_detail[:180]})" if error_detail else "")
                )
            try:
                exit_ip = ipaddress.ip_address(egress.stdout.strip())
            except ValueError:
                return False, "tunnel returned an invalid egress-IP response"
            if not exit_ip.is_global:
                return False, "tunnel egress did not return a public IP"
            return True, f"tunnel and HTTPS egress verified ({exit_ip})"
        except Exception as exc:
            return False, f"end-to-end test error: {exc}"
        finally:
            if isolated_tun and table_id and rule_pref:
                if rule_added:
                    try:
                        subprocess.run(
                            ["sudo", "ip", "rule", "del", "oif", isolated_tun, "table", table_id, "pref", rule_pref],
                            capture_output=True, timeout=5,
                        )
                    except Exception:
                        pass
                if route_added:
                    try:
                        subprocess.run(
                            ["sudo", "ip", "route", "flush", "table", table_id],
                            capture_output=True, timeout=5,
                        )
                    except Exception:
                        pass
            elif route_added and route_ip:
                try:
                    subprocess.run(
                        ["sudo", "ip", "route", "del", f"{route_ip}/32"],
                        capture_output=True, timeout=5,
                    )
                except Exception:
                    pass
            try:
                openvpn_pid = ""
                if os.path.exists(pid_path):
                    with open(pid_path, "r", encoding="utf-8") as handle:
                        openvpn_pid = handle.read().strip()
                if openvpn_pid.isdigit():
                    subprocess.run(
                        ["sudo", "kill", "-TERM", openvpn_pid],
                        capture_output=True, timeout=5,
                    )
                    if process and process.poll() is None:
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            subprocess.run(
                                ["sudo", "kill", "-KILL", openvpn_pid],
                                capture_output=True, timeout=5,
                            )
                            process.wait(timeout=5)
                elif process and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            except Exception:
                if process and process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=2)
                    except Exception:
                        pass


SHARED_INFRA_SOURCES = frozenset({"riseup"})


def run_end_to_end_checks(healthy_servers: list):
    """Run parallel time-bounded E2E checks across all publishable source/protocol groups."""
    if os.environ.get("RUN_E2E_TESTS", "1").strip().lower() in {"0", "false", "no"}:
        print("VPN E2E checks disabled by RUN_E2E_TESTS.")
        return healthy_servers
    if not healthy_servers:
        print("VPN E2E checks skipped: no health-checked servers.")
        return healthy_servers
    if not install_openvpn_client():
        print("VPN E2E checks skipped because the OpenVPN client is unavailable; continuing other sources.")
        return healthy_servers
    grouped = {}
    for server in healthy_servers:
        if server.get("_publishable", True) and server.get("protocol") in {"tcp", "udp"}:
            key = (str(server.get("source", "")).lower(), server["protocol"])
            grouped.setdefault(key, []).append(server)

    groups = sorted(grouped.items())
    overall_start = time.monotonic()
    overall_deadline = overall_start + max(0.0, E2E_TIME_BUDGET_SECONDS)
    workers = max(1, int(E2E_MAX_WORKERS))

    # Build per-group ordered candidate queues (TLS-keyed + lowest ping first).
    group_queues = {}
    group_targets = {}
    group_stats = {}
    for (source, proto), candidates in groups:
        ordered = sorted(
            candidates,
            key=lambda x: (0 if x.get("_has_tls_key") else 1, x.get("ping_ms", float("inf"))),
        )
        is_shared_infra = source in SHARED_INFRA_SOURCES
        max_attempts = E2E_SHARED_INFRA_MAX_ATTEMPTS if is_shared_infra else E2E_MAX_TESTS_PER_GROUP
        if max_attempts > 0:
            ordered = ordered[:max_attempts]
        target_passes = E2E_SHARED_INFRA_TARGET_PASSES if (is_shared_infra and E2E_SHARED_INFRA_TARGET_PASSES > 0) else None
        group_queues[(source, proto)] = ordered
        group_targets[(source, proto)] = target_passes
        group_stats[(source, proto)] = {"passes": 0, "attempts": 0, "reasons": []}

    # Interleave candidates round-robin across groups so every source/protocol gets fair E2E coverage.
    interleaved = []
    max_len = max((len(q) for q in group_queues.values()), default=0)
    for pos in range(max_len):
        for key in sorted(group_queues.keys()):
            q = group_queues[key]
            if pos < len(q):
                interleaved.append((key, q[pos]))

    # Resolve egress check IP once so parallel workers do not hammer DNS.
    shared_egress_ip = None
    try:
        shared_egress_ip = socket.gethostbyname("api.ipify.org")
    except OSError:
        shared_egress_ip = None

    failed_ids = set()
    state_lock = threading.Lock()
    slot_pool = queue.Queue()
    for slot_idx in range(workers):
        slot_pool.put(slot_idx)

    def _run_one(group_key, server):
        source, proto = group_key
        with state_lock:
            stats = group_stats[group_key]
            target = group_targets[group_key]
            if target is not None and stats["passes"] >= target:
                return
            if stats["attempts"] > 0 and time.monotonic() >= overall_deadline:
                return

        slot_id = slot_pool.get()
        try:
            with state_lock:
                stats = group_stats[group_key]
                target = group_targets[group_key]
                if target is not None and stats["passes"] >= target:
                    return
                if stats["attempts"] > 0 and time.monotonic() >= overall_deadline:
                    return
                stats["attempts"] += 1

            _E2E_THREAD_LOCAL.slot_id = slot_id if workers > 1 else None
            _E2E_THREAD_LOCAL.egress_ip = shared_egress_ip
            ok, detail = run_openvpn_end_to_end(server)
            print(
                f"{source.upper()} E2E {'PASS' if ok else 'ATTEMPT FAILED'}: {proto.upper()} "
                f"{server['ip']}:{server['port']} - {detail}"
            )
            with state_lock:
                if ok:
                    server["e2e_verified"] = True
                    server["last_verified_unix"] = int(time.time())
                    group_stats[group_key]["passes"] += 1
                else:
                    failed_ids.add(server.get("id"))
                    group_stats[group_key]["reasons"].append(f"{server['ip']}:{server['port']}: {detail}")
        finally:
            _E2E_THREAD_LOCAL.slot_id = None
            _E2E_THREAD_LOCAL.egress_ip = None
            slot_pool.put(slot_id)

    if workers == 1:
        for group_key, server in interleaved:
            _run_one(group_key, server)
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_run_one, group_key, server) for group_key, server in interleaved]
            for fut in futures:
                fut.result()

    elapsed = time.monotonic() - overall_start
    passed_groups = 0
    checked_groups = len(groups)
    total_server_passes = 0
    total_server_attempts = 0
    failed_groups = set()
    for (source, proto), _ in groups:
        stats = group_stats[(source, proto)]
        total_server_passes += stats["passes"]
        total_server_attempts += stats["attempts"]
        if stats["passes"] > 0:
            passed_groups += 1
            print(
                f"{source.upper()} E2E GROUP PASS ({proto.upper()}): "
                f"{stats['passes']}/{stats['attempts']} candidate(s) passed."
            )
        else:
            failed_groups.add((source, proto))
            print(
                f"{source.upper()} E2E GROUP EXCLUDED: {proto.upper()} all {stats['attempts']} "
                f"attempted candidate(s) failed. Reason: {'; '.join(stats['reasons'][:4]) or 'no candidates'}"
            )

    expected = {"vpngate": "VPNGate", "riseup": "RiseupVPN"}
    for source, label in expected.items():
        for proto in ("tcp", "udp"):
            if (source, proto) not in grouped:
                print(f"{label} E2E {proto.upper()}: NOT AVAILABLE (no health-checked profile)")
    print(
        f"VPN E2E summary ({workers} worker(s), {elapsed:.1f}s): {passed_groups}/{checked_groups} "
        f"available provider/protocol checks passed ({total_server_passes}/{total_server_attempts} "
        f"individual server checks passed)."
    )
    before = len(healthy_servers)
    if E2E_REQUIRE_VERIFIED:
        healthy_servers = [
            server for server in healthy_servers
            if server.get("e2e_verified") is True
            and (str(server.get("source", "")).lower(), server.get("protocol")) not in failed_groups
            and server.get("id") not in failed_ids
        ]
    else:
        healthy_servers = [
            server for server in healthy_servers
            if (str(server.get("source", "")).lower(), server.get("protocol")) not in failed_groups
            and server.get("id") not in failed_ids
        ]
    if before != len(healthy_servers):
        mode = "unverified/failed" if E2E_REQUIRE_VERIFIED else "failed"
        print(
            f"Excluded {before - len(healthy_servers)} {mode} profile(s), including every member of "
            f"{len(failed_groups)} source/protocol group(s) that failed E2E."
        )
    return healthy_servers


def filter_max_ping_servers(servers: list):
    """Keep only records with a measured ping at or below MAX_PING_MS."""
    kept=[x for x in servers if isinstance(x.get("ping_ms"),(int,float)) and 0 < x["ping_ms"] <= MAX_PING_MS]
    if len(kept) != len(servers):
        print(f"Excluded {len(servers)-len(kept)} server(s) above MAX_PING_MS={MAX_PING_MS} or without valid latency.")
    return kept

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.S,
)


def _extract_block_min_expiry(ovpn_text: str, tag: str):
    block_match = re.search(rf"<{tag}>(.*?)</{tag}>", ovpn_text, re.IGNORECASE | re.S)
    if not block_match:
        return None
    expiries = []
    for cert_pem in PEM_CERT_RE.findall(block_match.group(1)):
        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii", errors="ignore"))
            if hasattr(cert, "not_valid_after_utc"):
                ts = int(cert.not_valid_after_utc.timestamp())
            else:
                ts = int(cert.not_valid_after.replace(tzinfo=timezone.utc).timestamp())
            expiries.append(ts)
        except Exception:
            continue
    return min(expiries) if expiries else None


def extract_ovpn_cert_expiry(ovpn_text: str) -> dict:
    """Extract X.509 expiry timestamps from inline <cert> and <ca> blocks."""
    client_expiry = _extract_block_min_expiry(ovpn_text, "cert")
    ca_expiry = _extract_block_min_expiry(ovpn_text, "ca")
    known = [ts for ts in (client_expiry, ca_expiry) if ts is not None]
    return {
        "cert_not_after_unix": min(known) if known else None,
        "client_cert_not_after_unix": client_expiry,
        "ca_cert_not_after_unix": ca_expiry,
    }


def build_client_ping_config(ip: str, port: int, proto: str, has_tls_key: bool = False) -> dict:
    """Build additive client-side ping metadata supporting both TCP and UDP servers."""
    normalized_proto = str(proto or "udp").lower()
    if normalized_proto == "tcp":
        method = "tcp_connect"
    elif has_tls_key:
        method = "tcp_connect_companion"
    else:
        method = "openvpn_udp_reset"
    return {
        "protocol": normalized_proto,
        "host": ip,
        "port": int(port),
        "method": method,
        "has_tls_key": bool(has_tls_key),
    }


def load_uptime_history(path: str) -> dict:
    """Load rolling uptime history JSON from previous run; return empty state if missing/invalid."""
    if not path or not os.path.isfile(path):
        return {"max_window": HISTORY_MAX_RUNS, "servers": {}}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        servers = data.get("servers", {})
        if not isinstance(servers, dict):
            return {"max_window": HISTORY_MAX_RUNS, "servers": {}}
        cleaned = {}
        for sid, entry in servers.items():
            if not isinstance(sid, str) or not isinstance(entry, dict):
                continue
            hist = "".join(ch for ch in str(entry.get("h", "")) if ch in {"0", "1"})[-HISTORY_MAX_RUNS:]
            if hist:
                cleaned[sid] = {
                    "h": hist,
                    "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
                }
        return {"max_window": HISTORY_MAX_RUNS, "servers": cleaned}
    except Exception:
        return {"max_window": HISTORY_MAX_RUNS, "servers": {}}


def compute_server_score(server: dict) -> int:
    """Compute a 0-100 quality score from ping, rolling uptime, E2E verification, and speed."""
    ping_ms = server.get("ping_ms")
    if isinstance(ping_ms, (int, float)) and ping_ms > 0:
        if ping_ms <= 50:
            ping_pts = 40.0
        elif ping_ms >= MAX_PING_MS:
            ping_pts = 0.0
        else:
            span = max(1.0, float(MAX_PING_MS - 50))
            ping_pts = 40.0 * (1.0 - (float(ping_ms) - 50.0) / span)
    else:
        ping_pts = 0.0

    uptime_pct = float(server.get("uptime_percent", 0.0) or 0.0)
    uptime_checks = int(server.get("uptime_checks", 0) or 0)
    if uptime_checks <= 0:
        uptime_pts = 15.0
    elif uptime_checks < 5:
        # Smoothly blend from neutral starter score (15 pts) toward observed uptime as samples grow.
        weight = uptime_checks / 5.0
        uptime_pts = 15.0 * (1.0 - weight) + (uptime_pct / 100.0 * 25.0) * weight
    else:
        uptime_pts = (uptime_pct / 100.0) * 25.0

    e2e_pts = 20.0 if server.get("e2e_verified") else 0.0

    speed_mbps = float(server.get("speed_mbps", 0.0) or 0.0)
    if speed_mbps > 0:
        speed_pts = min(15.0, (speed_mbps / 50.0) * 15.0)
    else:
        # Providers like RiseupVPN do not report advertised Mbps; assign neutral midpoint.
        speed_pts = 8.0

    return max(0, min(100, int(round(ping_pts + uptime_pts + e2e_pts + speed_pts))))


def apply_history_and_scores(servers: list, prev_history: dict, now_unix: int | None = None) -> dict:
    """Update rolling uptime history with current live servers and attach uptime & score fields."""
    ts = int(time.time()) if now_unix is None else int(now_unix)
    window = max(1, int(HISTORY_MAX_RUNS))
    prev_servers = prev_history.get("servers", {}) if isinstance(prev_history, dict) else {}
    live_ids = {s["id"] for s in servers}
    next_servers = {}

    for server in servers:
        sid = server["id"]
        old_hist = str(prev_servers.get(sid, {}).get("h", ""))
        new_hist = (old_hist + "1")[-window:]
        checks = len(new_hist)
        up = new_hist.count("1")
        server["uptime_percent"] = round((up / checks) * 100.0, 1) if checks else 100.0
        server["uptime_checks"] = checks
        server["score"] = compute_server_score(server)
        next_servers[sid] = {"h": new_hist, "last_seen_unix": ts}

    for sid, entry in prev_servers.items():
        if sid in live_ids:
            continue
        new_hist = (str(entry.get("h", "")) + "0")[-window:]
        if "1" in new_hist:
            next_servers[sid] = {
                "h": new_hist,
                "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
            }

    return {
        "max_window": window,
        "last_updated_unix": ts,
        "servers": next_servers,
    }


def process_server(item):
    now_unix = int(time.time())
    cert_info = extract_ovpn_cert_expiry(item["ovpn_text"])
    if cert_info["cert_not_after_unix"] is not None and cert_info["cert_not_after_unix"] <= now_unix:
        return None
    has_tls_key = bool(item.get("has_tls_key", False))
    alive, ping_ms = check_server_health(
        item["ip"],
        item["port"],
        item["protocol"],
        has_tls_key=has_tls_key,
    )
    if not alive or ping_ms is None:
        return None
    cc = normalize_country_code(item["country_code"])
    server_id = make_server_id(item["ip"], item["port"], item["protocol"], item.get("source", "vpngate"))
    config_path = f"configs/{server_id}.ovpn"
    verified_unix = int(time.time())
    return {
        "id": server_id,
        "ip": item["ip"],
        "port": item["port"],
        "protocol": item["protocol"],
        "country": item["country"],
        "country_code": cc,
        "continent": item.get("continent", "Unknown"),
        "continent_code": item.get("continent_code", "XX"),
        "flag_emoji": country_code_to_emoji(cc),
        "flag_url": country_code_to_flag_url(cc),
        "isp": "Unknown",
        "region": None,
        "region_name": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "timezone": None,
        "utc_offset_seconds": None,
        "org": None,
        "asn": None,
        "as_name": None,
        "mobile": None,
        "proxy": None,
        "hosting": None,
        "geo_ok": False,
        "geo_source": None,
        "ping_ms": ping_ms,
        "speed_mbps": float(item.get("speed_mbps", 0.0) or 0.0),
        "source": item["source"],
        "_publishable": bool(item.get("publishable", True)),
        "_has_tls_key": has_tls_key,
        "username": item.get("username", ""),
        "password": item.get("password", ""),
        "config_path": config_path,
        "config_url": f"{CDN_BASE_URL}/{config_path}",
        "client_ping": build_client_ping_config(item["ip"], item["port"], item["protocol"], has_tls_key),
        "e2e_verified": False,
        "last_verified_unix": verified_unix,
        "cert_not_after_unix": cert_info["cert_not_after_unix"],
        "client_cert_not_after_unix": cert_info["client_cert_not_after_unix"],
        "ca_cert_not_after_unix": cert_info["ca_cert_not_after_unix"],
        "uptime_percent": 100.0,
        "uptime_checks": 1,
        "score": 0,
        "_ovpn_text": item["ovpn_text"],
    }


def write_output_bundle(healthy_servers: list, output_dir: str, history_state: dict | None = None) -> None:
    """লাইটওয়েট servers_meta.json, আলাদা configs/*.ovpn এবং ব্যাকওয়ার্ড-কম্প্যাটিবল servers.json তৈরি করে।"""
    # Fail closed before touching the existing output. Only VPNGate and RiseupVPN are approved.
    healthy_servers = filter_max_ping_servers(healthy_servers)
    for server in healthy_servers:
        source = str(server.get("source", "")).strip().lower()
        if source not in {"vpngate", "riseup"}:
            raise ValueError(
                f"Refusing to publish non-approved/private source: {server.get('source', 'unknown')}"
            )
        # Embedded client keys are required by these providers' OpenVPN profiles.
    parent_dir = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".onevpn-staging-", dir=parent_dir)
    backup_dir = None
    configs_dir = os.path.join(staging_dir, "configs")
    os.makedirs(configs_dir, exist_ok=True)

    now_unix = int(time.time())
    meta_servers = []
    full_servers = []

    for original in healthy_servers:
        server = {
            key: value
            for key, value in original.items()
            if key not in {"_ovpn_text", "_publishable", "_has_tls_key"}
        }
        ovpn_text = original["_ovpn_text"]
        server["config_sha256"] = hashlib.sha256(ovpn_text.encode("utf-8")).hexdigest()
        ovpn_file = os.path.join(staging_dir, server["config_path"])
        os.makedirs(os.path.dirname(ovpn_file), exist_ok=True)
        with open(ovpn_file, "w", encoding="utf-8") as f:
            f.write(ovpn_text)
        meta_servers.append(server)
        full_servers.append({**server, "ovpn_base64": base64.b64encode(ovpn_text.encode("utf-8")).decode("utf-8")})

    meta_payload = {
        "app": "OneVPN",
        "last_updated_unix": now_unix,
        "total_servers": len(meta_servers),
        "cdn_base_url": CDN_BASE_URL,
        "servers": meta_servers,
    }
    full_payload = {
        "app": "OneVPN",
        "last_updated_unix": now_unix,
        "total_servers": len(full_servers),
        "cdn_base_url": CDN_BASE_URL,
        "servers": full_servers,
    }

    with open(os.path.join(staging_dir, "servers_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta_payload, f, separators=(",", ":"), ensure_ascii=False)
    with open(os.path.join(staging_dir, "servers.json"), "w", encoding="utf-8") as f:
        json.dump(full_payload, f, separators=(",", ":"), ensure_ascii=False)
    if history_state is not None:
        with open(os.path.join(staging_dir, "history.json"), "w", encoding="utf-8") as f:
            json.dump(history_state, f, separators=(",", ":"), ensure_ascii=False)
    try:
        if os.path.exists(output_dir):
            backup_dir = output_dir + ".backup-" + str(os.getpid())
            os.replace(output_dir, backup_dir)
        os.replace(staging_dir, output_dir)
        if backup_dir and os.path.exists(backup_dir): shutil.rmtree(backup_dir)
    except Exception:
        if backup_dir and os.path.exists(backup_dir) and not os.path.exists(output_dir): os.replace(backup_dir, output_dir)
        raise
    finally:
        if os.path.exists(staging_dir): shutil.rmtree(staging_dir, ignore_errors=True)


def deduplicate_candidates(raw_candidates):
    """Keep one record per endpoint, preferring first-party approved providers."""
    source_priority = {"vpngate": 0, "riseup": 1}
    unique_map = {}
    for item in raw_candidates:
        ip, port, proto, has_tls_key = extract_server_endpoint(item["ovpn_text"])
        if not ip:
            continue
        key = (ip, port, proto)
        item.update({
            "ip": ip,
            "port": port,
            "protocol": proto,
            "has_tls_key": has_tls_key,
            "ovpn_text": pin_remote_ip(item["ovpn_text"], ip, port),
        })
        previous = unique_map.get(key)
        priority = source_priority.get(str(item.get("source", "")).lower(), 99)
        old_priority = source_priority.get(str(previous.get("source", "")).lower(), 100) if previous else 100
        if previous is None or priority < old_priority:
            unique_map[key] = item
    return unique_map


def main():
    raw_candidates = []
    source_fetchers = [
        ("VPNGate", fetch_vpngate),
        ("RiseupVPN", fetch_riseup),
    ]
    for source_name, fetcher in source_fetchers:
        try:
            fetched = fetcher()
            accepted = []
            for candidate in fetched:
                raw_text = candidate.get("ovpn_text", "")
                candidate["requires_auth"] = bool(candidate.get("requires_auth", re.search(
                    r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", raw_text
                )))
                candidate.setdefault("username", "")
                candidate.setdefault("password", "")
                try:
                    candidate["ovpn_text"] = patch_ovpn_config(
                        raw_text, candidate["requires_auth"]
                    )
                except ValueError:
                    continue
                accepted.append(candidate)
            raw_candidates.extend(accepted)
            print(f"{source_name}: source completed with {len(accepted)} profiles")
        except Exception as exc:
            print(f"{source_name} source failed independently: {exc}")

    raw_counts = Counter(item["source"] for item in raw_candidates)
    print(f"Fetched raw candidates by source: {dict(raw_counts)}")

    unique_map = deduplicate_candidates(raw_candidates)

    print(f"Checking health for {len(unique_map)} unique endpoints (TCP + UDP)...")
    healthy_servers = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        for res in executor.map(process_server, unique_map.values()):
            if res:
                healthy_servers.append(res)

    live_counts = Counter(s["source"] for s in healthy_servers)
    print(f"Live servers by source: {dict(live_counts)}")

    healthy_servers = run_end_to_end_checks(healthy_servers)

    publishable_servers = filter_max_ping_servers([server for server in healthy_servers if server.get("_publishable", True)])
    source_counts = Counter(str(server.get("source", "")).lower() for server in publishable_servers)
    print("Per-source publishable servers: " + ", ".join(f"{label}={source_counts.get(slug, 0)}" for label, slug in (("VPNGate", "vpngate"), ("RiseupVPN", "riseup"))))

    if len(publishable_servers) < MIN_SERVERS_THRESHOLD:
        message = (
            f"Safety guard triggered: only {len(publishable_servers)} publishable live servers found "
            f"(minimum required: {MIN_SERVERS_THRESHOLD}). Skipping output generation to keep existing data."
        )
        print(message)
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            print(f"::error::{message}")
        return 2

    print(f"Running GeoIP lookup for {len(publishable_servers)} publishable live servers...")
    enrich_with_geoip(publishable_servers)

    prev_history = load_uptime_history(HISTORY_INPUT_PATH)
    next_history = apply_history_and_scores(publishable_servers, prev_history)

    publishable_servers.sort(
        key=lambda x: (not x.get("e2e_verified", False), -x.get("score", 0), x["ping_ms"])
    )
    write_output_bundle(publishable_servers, OUTPUT_DIR, history_state=next_history)

    meta_kb = os.path.getsize(os.path.join(OUTPUT_DIR, "servers_meta.json")) / 1024
    full_kb = os.path.getsize(os.path.join(OUTPUT_DIR, "servers.json")) / 1024
    print(
        f"Done! Saved {len(publishable_servers)} publishable servers -> "
        f"servers_meta.json ({meta_kb:.1f} KB), servers.json ({full_kb:.1f} KB), "
        f"and {len(publishable_servers)} individual .ovpn files in {OUTPUT_DIR}/configs/."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
