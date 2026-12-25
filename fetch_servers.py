import os
import re
import csv
import json
import math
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
from urllib.parse import quote, urlparse
import requests
from cryptography import x509
from io import StringIO
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HEALTH_CHECK_TIMEOUT = float(os.environ.get("HEALTH_CHECK_TIMEOUT", "2.0"))
HEALTH_PROBE_SAMPLES = int(os.environ.get("HEALTH_PROBE_SAMPLES", "3"))
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "30"))
MIN_SERVERS_THRESHOLD = int(os.environ.get("MIN_SERVERS_THRESHOLD", "5"))
MIN_SERVER_RETENTION_RATIO = float(os.environ.get("MIN_SERVER_RETENTION_RATIO", "0.45"))
PROVIDER_WIPEOUT_MIN_PREV = int(os.environ.get("PROVIDER_WIPEOUT_MIN_PREV", "5"))
DROP_GUARD_MAX_STALE_SECONDS = int(os.environ.get("DROP_GUARD_MAX_STALE_SECONDS", "10800"))
ALLOW_LARGE_SERVER_DROP = os.environ.get("ALLOW_LARGE_SERVER_DROP", "0").strip().lower() in {"1", "true", "yes"}
MAX_PING_MS = int(os.environ.get("MAX_PING_MS", "800"))
E2E_MAX_WORKERS = int(os.environ.get("E2E_MAX_WORKERS", "10"))
E2E_TIME_BUDGET_SECONDS = float(os.environ.get("E2E_TIME_BUDGET_SECONDS", "360"))
E2E_HANDSHAKE_TIMEOUT_SECONDS = float(os.environ.get("E2E_HANDSHAKE_TIMEOUT_SECONDS", "22"))
E2E_MAX_TESTS_PER_GROUP = int(os.environ.get("E2E_MAX_TESTS_PER_GROUP", "0"))
E2E_SHARED_INFRA_TARGET_PASSES = int(os.environ.get("E2E_SHARED_INFRA_TARGET_PASSES", "0"))
E2E_SHARED_INFRA_MAX_ATTEMPTS = int(os.environ.get("E2E_SHARED_INFRA_MAX_ATTEMPTS", "0"))
E2E_REQUIRE_VERIFIED = os.environ.get("E2E_REQUIRE_VERIFIED", "1").strip().lower() not in {"0", "false", "no"}
E2E_SPEEDTEST_ENABLED = os.environ.get("E2E_SPEEDTEST_ENABLED", "1").strip().lower() not in {"0", "false", "no"}
E2E_SPEEDTEST_HOST = os.environ.get("E2E_SPEEDTEST_HOST", "speed.cloudflare.com")
E2E_SPEEDTEST_DOWN_BYTES = int(os.environ.get("E2E_SPEEDTEST_DOWN_BYTES", "524288"))
E2E_SPEEDTEST_UP_BYTES = int(os.environ.get("E2E_SPEEDTEST_UP_BYTES", "262144"))
E2E_SPEEDTEST_TIMEOUT_SECONDS = int(os.environ.get("E2E_SPEEDTEST_TIMEOUT_SECONDS", "10"))
_E2E_THREAD_LOCAL = threading.local()
HISTORY_INPUT_PATH = os.environ.get("HISTORY_INPUT_PATH", "")
PREV_META_PATH = os.environ.get("PREV_META_PATH", "")
HISTORY_MAX_RUNS = int(os.environ.get("HISTORY_MAX_RUNS", "48"))
MIN_HISTORY_SAMPLE_INTERVAL_SECONDS = int(os.environ.get("MIN_HISTORY_SAMPLE_INTERVAL_SECONDS", "900"))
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


def measure_endpoint_quality(
    ip: str,
    port: int,
    proto: str,
    has_tls_key: bool = False,
    samples: int | None = None,
) -> dict:
    """Measure median RTT, jitter, and probe packet loss across rapid samples (fast-failing on sample 1)."""
    total = max(1, int(HEALTH_PROBE_SAMPLES if samples is None else samples))
    alive, first_rtt = check_server_health(ip, port, proto, has_tls_key=has_tls_key)
    if not alive or first_rtt is None:
        return {
            "alive": False,
            "ping_ms": None,
            "jitter_ms": None,
            "packet_loss_percent": 100.0,
        }

    rtts = [int(first_rtt)]
    for _ in range(total - 1):
        ok, rtt = check_server_health(ip, port, proto, has_tls_key=has_tls_key)
        if ok and rtt is not None:
            rtts.append(int(rtt))

    sorted_rtts = sorted(rtts)
    median_ping = sorted_rtts[len(sorted_rtts) // 2]
    if len(rtts) >= 2:
        diffs = [abs(rtts[idx + 1] - rtts[idx]) for idx in range(len(rtts) - 1)]
        jitter_ms = round(sum(diffs) / len(diffs), 1)
    else:
        jitter_ms = 0.0
    loss_pct = round(((total - len(rtts)) / total) * 100.0, 1)
    return {
        "alive": True,
        "ping_ms": median_ping,
        "jitter_ms": jitter_ms,
        "packet_loss_percent": loss_pct,
    }


GEO_PROVIDER = os.environ.get("GEO_PROVIDER", "ip-api").strip().lower()
GEO_HTTPS_PRIMARY_URL = os.environ.get("GEO_HTTPS_PRIMARY_URL", "https://ipwho.is/{ip}")
GEO_HTTPS_FALLBACK_URL = os.environ.get("GEO_HTTPS_FALLBACK_URL", "https://freeipapi.com/api/json/{ip}")
GEO_HTTPS_WORKERS = int(os.environ.get("GEO_HTTPS_WORKERS", "6"))
GEO_CACHE_TTL_SECONDS = int(os.environ.get("GEO_CACHE_TTL_SECONDS", str(7 * 86400)))
GEO_CACHE_MAX_ENTRIES = int(os.environ.get("GEO_CACHE_MAX_ENTRIES", "2000"))

GEO_URL = "http://ip-api.com/batch"  # primary for accurate Proxy/VPN+Hosting+Mobile detection; free tier is HTTP only
GEO_SINGLE_URL = "http://ip-api.com/json/{ip}"  # secondary ip-api endpoint (separate 45 req/min quota)
GEO_SINGLE_MIN_INTERVAL = float(os.environ.get("GEO_SINGLE_MIN_INTERVAL", "1.4"))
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


def fetch_ipapi_single(ip: str) -> tuple[dict | None, dict]:
    """GET one IP from ip-api.com single-IP endpoint (separate 45 req/min quota)."""
    if not is_public_ipv4(ip):
        return None, {}
    url = GEO_SINGLE_URL.format(ip=quote(ip, safe=""))
    for attempt in range(2):
        try:
            res = requests.get(url, params={"fields": GEO_FIELDS}, headers=HEADERS, timeout=15)
        except requests.RequestException:
            if attempt == 0:
                time.sleep(2)
                continue
            return None, {}
        if res.status_code == 429 and attempt == 0:
            wait_sec = min(_header_int(res.headers, "X-Ttl", 5) + 1, 65)
            time.sleep(wait_sec)
            continue
        if res.status_code == 200:
            try:
                row = res.json()
            except ValueError:
                return None, {}
            if isinstance(row, dict):
                if row.get("status") == "success":
                    row.setdefault("query", ip)
                return row, res.headers
        break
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


def _normalize_ipwhois_payload(ip: str, data: dict) -> dict | None:
    if not isinstance(data, dict) or data.get("success") is not True:
        return None
    conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    tz = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
    asn_num = conn.get("asn")
    org_val = conn.get("org")
    isp_val = conn.get("isp") or org_val
    as_str = f"AS{asn_num} {org_val}".strip() if asn_num else None
    conn_type = str(conn.get("type") or "").strip().lower()
    return {
        "status": "success",
        "query": ip,
        "country": data.get("country"),
        "countryCode": data.get("country_code"),
        "continent": data.get("continent"),
        "continentCode": data.get("continent_code"),
        "region": data.get("region_code"),
        "regionName": data.get("region"),
        "city": data.get("city"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tz.get("id"),
        "offset": tz.get("offset"),
        "isp": isp_val,
        "org": org_val,
        "as": as_str,
        "asname": org_val,
        "mobile": (conn_type in {"mobile", "cellular"}) if conn_type else None,
        "proxy": (conn_type in {"vpn", "proxy", "tor"}) if conn_type else None,
        "hosting": (conn_type == "hosting") if conn_type else None,
        "_geo_source": "ipwho.is",
    }


def _normalize_freeipapi_payload(ip: str, data: dict) -> dict | None:
    if not isinstance(data, dict) or not data.get("countryCode"):
        return None
    tzs = data.get("timeZones") if isinstance(data.get("timeZones"), list) else []
    asn_num = data.get("asn")
    asn_org = data.get("asnOrganization")
    as_str = f"AS{asn_num} {asn_org}".strip() if asn_num else None
    is_proxy = data.get("isProxy") if isinstance(data.get("isProxy"), bool) else None
    return {
        "status": "success",
        "query": ip,
        "country": data.get("countryName"),
        "countryCode": data.get("countryCode"),
        "continent": data.get("continent"),
        "continentCode": data.get("continentCode"),
        "region": data.get("regionCode"),
        "regionName": data.get("regionName"),
        "city": data.get("cityName"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tzs[0] if tzs and isinstance(tzs[0], str) else None,
        "offset": None,
        "isp": asn_org,
        "org": asn_org,
        "as": as_str,
        "asname": asn_org,
        "mobile": None,
        "proxy": is_proxy,
        "hosting": None,
        "_geo_source": "freeipapi.com",
    }


def fetch_https_geo_single(ip: str, state: dict | None = None) -> dict | None:
    """Resolve GeoIP over encrypted HTTPS (ipwho.is primary -> freeipapi.com fallback)."""
    if not is_public_ipv4(ip):
        return None

    skip_primary = False
    state_lock = state.get("lock") if isinstance(state, dict) else None
    if isinstance(state, dict):
        if state_lock:
            with state_lock:
                skip_primary = bool(state.get("primary_exhausted"))
        else:
            skip_primary = bool(state.get("primary_exhausted"))

    def _mark_primary_exhausted() -> None:
        if not isinstance(state, dict):
            return
        if state_lock:
            with state_lock:
                state["primary_exhausted"] = True
        else:
            state["primary_exhausted"] = True

    primary_url = GEO_HTTPS_PRIMARY_URL.format(ip=quote(ip, safe=""))
    if not skip_primary and primary_url.startswith("https://"):
        try:
            res = requests.get(primary_url, headers=HEADERS, timeout=10)
            if res.status_code == 429:
                _mark_primary_exhausted()
            elif res.status_code == 200:
                payload = res.json()
                normalized = _normalize_ipwhois_payload(ip, payload)
                if normalized:
                    return normalized
                if (
                    isinstance(payload, dict)
                    and payload.get("success") is False
                    and "limit" in str(payload.get("message") or "").lower()
                ):
                    _mark_primary_exhausted()
        except (requests.RequestException, ValueError):
            pass

    fallback_url = GEO_HTTPS_FALLBACK_URL.format(ip=quote(ip, safe=""))
    if fallback_url.startswith("https://"):
        for attempt in range(2):
            try:
                res = requests.get(fallback_url, headers=HEADERS, timeout=10)
                if res.status_code == 429 and attempt == 0:
                    time.sleep(2)
                    continue
                if res.status_code == 200:
                    normalized = _normalize_freeipapi_payload(ip, res.json())
                    if normalized:
                        return normalized
                break
            except (requests.RequestException, ValueError):
                break

    return None


def apply_geo(server: dict, geo: dict) -> None:
    """Copy a validated GeoIP row onto a server record. Missing/invalid values stay None."""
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
    server["geo_source"] = _clean_geo_str(geo.get("_geo_source"), 40) or "ip-api.com"


def _prune_geo_cache(cache: dict, now_unix: int) -> dict:
    if not isinstance(cache, dict):
        return {}
    valid = []
    for ip, entry in cache.items():
        if not isinstance(ip, str) or not isinstance(entry, dict):
            continue
        ts = int(entry.get("ts", 0) or 0)
        row = entry.get("row")
        if ts > 0 and (now_unix - ts) <= GEO_CACHE_TTL_SECONDS and isinstance(row, dict):
            valid.append((ts, ip, {"ts": ts, "row": row}))
    valid.sort(key=lambda item: item[0], reverse=True)
    return {ip: payload for _, ip, payload in valid[:max(1, GEO_CACHE_MAX_ENTRIES)]}


def enrich_with_geoip(
    servers: list,
    geo_cache: dict | None = None,
    now_unix: int | None = None,
    provider: str | None = None,
) -> dict:
    """Enrich servers with GeoIP metadata (ip-api.com primary + single-IP fallback + 7-day cache by default)."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    active_provider = (provider or GEO_PROVIDER or "ip-api").strip().lower()
    next_cache = _prune_geo_cache(geo_cache or {}, now)

    uncached_servers = []
    cache_hits = 0
    for server in servers:
        cached = next_cache.get(server["ip"])
        if cached and isinstance(cached.get("row"), dict):
            apply_geo(server, cached["row"])
            cache_hits += 1
        else:
            uncached_servers.append(server)

    if not uncached_servers:
        print(f"GeoIP done: {len(servers)}/{len(servers)} resolved ({cache_hits} from cache).")
        return next_cache

    geo_state = {"lock": threading.Lock(), "primary_exhausted": False}

    def _resolve_via_ipapi_single(target_servers: list) -> int:
        unique_ips = sorted({s["ip"] for s in target_servers})
        resolved_by_ip = {}
        last_single = 0.0
        for ip in unique_ips:
            gap = GEO_SINGLE_MIN_INTERVAL - (time.monotonic() - last_single)
            if last_single and gap > 0:
                time.sleep(gap)
            geo, headers = fetch_ipapi_single(ip)
            last_single = time.monotonic()
            if geo and geo.get("status") == "success":
                resolved_by_ip[ip] = geo
                next_cache[ip] = {"ts": now, "row": geo}
            if headers and _header_int(headers, "X-Rl", 1) <= 0:
                time.sleep(min(_header_int(headers, "X-Ttl", 5) + 1, 65))

        misses = 0
        for server in target_servers:
            geo = resolved_by_ip.get(server["ip"])
            if geo:
                apply_geo(server, geo)
            else:
                misses += 1
                print(f"GeoIP miss for {server['ip']}: secondary ip-api.com single-IP lookup failed")
        return misses

    def _resolve_via_https(target_servers: list) -> int:
        unique_ips = sorted({s["ip"] for s in target_servers})
        resolved_by_ip = {}
        workers = max(1, min(GEO_HTTPS_WORKERS, len(unique_ips)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for ip, geo in zip(
                unique_ips,
                executor.map(lambda target_ip: fetch_https_geo_single(target_ip, geo_state), unique_ips),
            ):
                if geo and geo.get("status") == "success":
                    resolved_by_ip[ip] = geo
                    next_cache[ip] = {"ts": now, "row": geo}

        misses = 0
        for server in target_servers:
            geo = resolved_by_ip.get(server["ip"])
            if geo:
                apply_geo(server, geo)
            else:
                misses += 1
                print(f"GeoIP miss for {server['ip']}: HTTPS lookup returned no valid record")
        return misses

    failed = 0
    if active_provider == "ip-api":
        servers_by_ip: dict[str, list[dict]] = {}
        for server in uncached_servers:
            servers_by_ip.setdefault(server["ip"], []).append(server)
        unique_ips = sorted(servers_by_ip.keys())

        last_request = 0.0
        for i in range(0, len(unique_ips), GEO_BATCH_SIZE):
            ip_batch = unique_ips[i:i + GEO_BATCH_SIZE]
            payload = [{"query": ip, "fields": GEO_FIELDS} for ip in ip_batch]

            gap = GEO_MIN_INTERVAL - (time.monotonic() - last_request)
            if last_request and gap > 0:
                time.sleep(gap)
            rows, headers = post_geo_batch(payload)
            last_request = time.monotonic()

            if rows is None:
                batch_servers = [srv for ip in ip_batch for srv in servers_by_ip[ip]]
                print(
                    f"GeoIP batch {i // GEO_BATCH_SIZE + 1} failed; falling back to secondary "
                    f"ip-api.com single-IP endpoint for {len(batch_servers)} servers ({len(ip_batch)} unique IPs)."
                )
                failed += _resolve_via_ipapi_single(batch_servers)
                continue

            by_query = {row.get("query"): row for row in rows if isinstance(row, dict)}
            for ip in ip_batch:
                geo = by_query.get(ip)
                targets = servers_by_ip[ip]
                if geo and geo.get("status") == "success":
                    next_cache[ip] = {"ts": now, "row": geo}
                    for server in targets:
                        apply_geo(server, geo)
                else:
                    failed += len(targets)
                    reason = (geo or {}).get("message", "no row returned")
                    print(f"GeoIP miss for {ip}: {reason}")

            if _header_int(headers, "X-Rl", 1) <= 0:
                time.sleep(min(_header_int(headers, "X-Ttl", 5) + 1, 65))

        still_unresolved = [
            srv for srv in uncached_servers
            if not srv.get("geo_ok") and is_public_ipv4(srv.get("ip", ""))
        ]
        if still_unresolved:
            print(
                f"GeoIP ip-api left {len(still_unresolved)} public IP server(s) unresolved; "
                "cascading to encrypted HTTPS fallback."
            )
            _resolve_via_https(still_unresolved)
            failed = sum(1 for srv in uncached_servers if not srv.get("geo_ok"))
    else:
        failed += _resolve_via_https(uncached_servers)

    next_cache = _prune_geo_cache(next_cache, now)
    print(
        f"GeoIP done ({active_provider}): {len(servers) - failed}/{len(servers)} resolved "
        f"({cache_hits} cached, {len(uncached_servers) - failed} fetched)."
    )
    return next_cache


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




def _validate_leap_https_url(url: str, label: str) -> None:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"{label} must use an https:// URL")
    host = parsed.hostname.strip().lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".internal"):
        raise ValueError(f"{label} points to a disallowed local host: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if isinstance(ip_obj, ipaddress.IPv4Address):
            if not is_routable_ipv4(str(ip_obj)):
                raise ValueError(f"{label} points to a non-routable IPv4 address: {host}")
        elif not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            raise ValueError(f"{label} points to a non-public IPv6 address: {host}")


def _assert_safe_leap_response(resp, label: str) -> None:
    final_url = getattr(resp, "url", None)
    if isinstance(final_url, str) and final_url.strip():
        _validate_leap_https_url(final_url, f"{label} redirect target")


def fetch_leap_provider(provider_name: str, provider_url: str, source_slug: str):
    """Discover a LEAP provider dynamically and build Android-compatible OpenVPN profiles."""
    candidates = []
    try:
        _validate_leap_https_url(provider_url, f"{provider_name} provider_url")
        provider_response = requests.get(provider_url, headers=HEADERS, timeout=(8, 20), verify=True)
        provider_response.raise_for_status()
        _assert_safe_leap_response(provider_response, f"{provider_name} provider_url")
        provider = provider_response.json()

        api_uri = str(provider["api_uri"]).rstrip("/")
        api_version = str(provider.get("api_version", "3") or "3").strip("/")
        ca_cert_uri = str(provider["ca_cert_uri"])
        _validate_leap_https_url(api_uri, f"{provider_name} api_uri")
        _validate_leap_https_url(ca_cert_uri, f"{provider_name} ca_cert_uri")

        ca_response = requests.get(ca_cert_uri, headers=HEADERS, timeout=(8, 25), verify=True)
        ca_response.raise_for_status()
        _assert_safe_leap_response(ca_response, f"{provider_name} ca_cert_uri")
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
        _assert_safe_leap_response(gateways_response, f"{provider_name} eip-service.json")
        service = gateways_response.json()
        gateways = service.get("gateways", [])
        if not isinstance(gateways, list) or not gateways:
            raise ValueError(f"{provider_name} API returned no gateways")

        # Request one shared client credential bundle per provider, not per gateway.
        cert_response = requests.get(
            f"{api_root}/cert", headers=HEADERS, timeout=(8, 30), verify=True,
        )
        cert_response.raise_for_status()
        _assert_safe_leap_response(cert_response, f"{provider_name} /cert")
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
                if not is_routable_ipv4(pinned_ip) or (reject_non_public_ip and not is_public_ipv4(pinned_ip)):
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
                    if is_valid_ipv4(host_val):
                        if not is_routable_ipv4(host_val):
                            return None, "remote endpoint is not a routable IPv4 address"
                        if reject_non_public_ip and not is_public_ipv4(host_val):
                            return None, "remote endpoint is not a public IPv4 address"
                    if not remote_emitted:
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


CONTROL_TLS_RE = re.compile(
    r"Control Channel:\s*(TLSv1\.[0-9]),\s*cipher\s+(?:TLSv1\.[0-9]\s+|TLSv1/SSLv3\s+)?([A-Za-z0-9_+-]+)",
    re.IGNORECASE,
)
DATA_CIPHER_RE = re.compile(
    r"(?:Outgoing\s+)?Data Channel:\s*Cipher\s+'([A-Za-z0-9-]+)'",
    re.IGNORECASE,
)


def parse_openvpn_log_telemetry(log_text: str) -> dict:
    """Extract negotiated TLS version, control cipher, and data cipher from OpenVPN verb-3 logs."""
    tls_version = None
    tls_cipher = None
    data_cipher = None
    if log_text:
        ctrl_match = CONTROL_TLS_RE.search(log_text)
        if ctrl_match:
            tls_version = ctrl_match.group(1).upper().replace("TLSV", "TLSv")
            tls_cipher = ctrl_match.group(2)
        data_match = DATA_CIPHER_RE.search(log_text)
        if data_match:
            data_cipher = data_match.group(1).upper()
    return {
        "tls_version": tls_version,
        "tls_cipher": tls_cipher,
        "data_cipher": data_cipher,
    }


def inspect_profile_leak_protection(ovpn_text: str) -> dict:
    """Verify whether a patched OpenVPN profile blocks server-pushed DNS and IPv6 leaks."""
    lowered_lines = [line.strip().lower() for line in (ovpn_text or "").splitlines() if line.strip()]
    ignores_pushed_dns = 'pull-filter ignore "dhcp-option dns"' in lowered_lines
    has_pinned_dns = any(line.startswith("dhcp-option dns ") for line in lowered_lines)
    ignores_route_v6 = 'pull-filter ignore "route-ipv6"' in lowered_lines
    ignores_ifconfig_v6 = 'pull-filter ignore "ifconfig-ipv6"' in lowered_lines
    return {
        "dns_leak_protected": bool(ignores_pushed_dns and has_pinned_dns),
        "ipv6_leak_protected": bool(ignores_route_v6 and ignores_ifconfig_v6),
    }


def has_public_ipv6_in_addr_output(stdout: str) -> bool:
    """Return True only if ip -6 addr output contains a publicly routable global IPv6 address (ignoring RFC 4193 ULA sinks like OpenVPN block-ipv6 fd15:53b6:dead::/64)."""
    for match in re.finditer(r"\binet6\s+([0-9a-fA-F:]+)(?:/\d+)?", stdout or ""):
        try:
            addr = ipaddress.IPv6Address(match.group(1))
        except ValueError:
            continue
        if addr.is_global and not addr.is_private:
            return True
    return False


def parse_curl_speedtest_output(stdout: str) -> float | None:
    """Parse '<http_code> <bytes> <speed_bytes_per_sec>' from curl -w into Mbps."""
    parts = (stdout or "").strip().split()
    if len(parts) != 3:
        return None
    try:
        http_code = int(parts[0])
        size_bytes = int(float(parts[1]))
        speed_bps = float(parts[2])
    except (TypeError, ValueError):
        return None
    if http_code != 200 or size_bytes <= 0 or speed_bps <= 0:
        return None
    return round((speed_bps * 8.0) / 1_000_000.0, 2)


def run_tunnel_speedtest(
    tun_device: str,
    speed_ip: str,
    isolated_tun: str | None,
    temp_dir: str,
    safe_env: dict,
) -> tuple[float | None, float | None]:
    """Run lightweight Download and Upload HTTPS speedtest bound directly to the VPN TUN interface."""
    timeout_sec = max(4, int(E2E_SPEEDTEST_TIMEOUT_SECONDS))
    sub_timeout = timeout_sec + 5
    base_cmd = (
        ["sudo", "curl", "-4", "--interface", tun_device]
        if isolated_tun
        else ["curl", "-4"]
    ) + [
        "--resolve", f"{E2E_SPEEDTEST_HOST}:443:{speed_ip}",
        "--noproxy", "*", "--silent", "--show-error",
        "--connect-timeout", "6", "--max-time", str(timeout_sec),
    ]

    down_mbps = None
    down_transport_ok = False
    try:
        down_bytes = max(1024, int(E2E_SPEEDTEST_DOWN_BYTES))
        down_res = subprocess.run(
            base_cmd + [
                "-o", os.devnull,
                "-w", "%{http_code} %{size_download} %{speed_download}",
                f"https://{E2E_SPEEDTEST_HOST}/__down?bytes={down_bytes}",
            ],
            capture_output=True, text=True, timeout=sub_timeout, env=safe_env,
        )
        if down_res.returncode == 0:
            down_transport_ok = True
            down_mbps = parse_curl_speedtest_output(down_res.stdout)
    except (Exception, subprocess.TimeoutExpired):
        down_mbps = None

    if not down_transport_ok:
        return None, None

    up_mbps = None
    try:
        up_bytes = max(1024, int(E2E_SPEEDTEST_UP_BYTES))
        up_path = os.path.join(temp_dir, "upload.bin")
        with open(up_path, "wb") as up_file:
            up_file.write(b"\x00" * up_bytes)
        os.chmod(up_path, 0o644)
        up_res = subprocess.run(
            base_cmd + [
                "-X", "POST",
                "--data-binary", f"@{up_path}",
                "-H", "Content-Type: application/octet-stream",
                "-o", os.devnull,
                "-w", "%{http_code} %{size_upload} %{speed_upload}",
                f"https://{E2E_SPEEDTEST_HOST}/__up",
            ],
            capture_output=True, text=True, timeout=sub_timeout, env=safe_env,
        )
        if up_res.returncode == 0:
            up_mbps = parse_curl_speedtest_output(up_res.stdout)
    except (Exception, subprocess.TimeoutExpired):
        up_mbps = None

    return down_mbps, up_mbps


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
        speed_ip = None
        speed_route_added = False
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
            handshake_start = time.monotonic()
            process = subprocess.Popen(
                ovpn_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=safe_env,
                start_new_session=True,
            )

            handshake_timeout = max(10.0, float(E2E_HANDSHAKE_TIMEOUT_SECONDS))
            deadline = handshake_start + handshake_timeout
            connected = False
            final_log_text = ""
            handshake_ms = None
            while time.monotonic() < deadline:
                if os.path.exists(log_path):
                    with open(log_path, "r", encoding="utf-8", errors="ignore") as handle:
                        log_text = handle.read()
                    if "Initialization Sequence Completed" in log_text:
                        connected = True
                        final_log_text = log_text
                        handshake_ms = max(1, int((time.monotonic() - handshake_start) * 1000))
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

                subprocess.run(
                    ["sudo", "ip", "rule", "del", "pref", rule_pref],
                    capture_output=True, text=True, timeout=5,
                )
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
            egress_start = time.monotonic()
            egress = subprocess.run(
                curl_cmd,
                capture_output=True, text=True, timeout=15, env=safe_env,
            )
            e2e_ping_ms = max(1, int((time.monotonic() - egress_start) * 1000))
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

            tls_info = parse_openvpn_log_telemetry(final_log_text)
            leak_info = inspect_profile_leak_protection(item.get("_ovpn_text", ""))
            # Live TUN IPv6 check: verify no global IPv6 address was assigned onto the tunnel interface.
            v6_check = subprocess.run(
                ["ip", "-6", "addr", "show", "dev", tun_device, "scope", "global"],
                capture_output=True, text=True, timeout=5,
            )
            has_global_tun_v6 = bool(v6_check.returncode == 0 and has_public_ipv6_in_addr_output(v6_check.stdout))
            item["e2e_handshake_ms"] = handshake_ms
            item["e2e_ping_ms"] = e2e_ping_ms
            item["tls_version"] = tls_info["tls_version"]
            item["tls_cipher"] = tls_info["tls_cipher"]
            item["data_cipher"] = tls_info["data_cipher"]
            item["exit_ip"] = str(exit_ip)
            item["dns_leak_protected"] = leak_info["dns_leak_protected"]
            item["ipv6_leak_protected"] = bool(leak_info["ipv6_leak_protected"] and not has_global_tun_v6)

            if E2E_SPEEDTEST_ENABLED:
                speed_ip = getattr(_E2E_THREAD_LOCAL, "speed_ip", None)
                if not speed_ip:
                    try:
                        speed_ip = socket.gethostbyname(E2E_SPEEDTEST_HOST)
                    except OSError:
                        speed_ip = None
                if speed_ip and is_public_ipv4(speed_ip):
                    speed_route_ok = False
                    if isolated_tun and table_id and rule_pref:
                        if speed_ip == route_ip:
                            speed_route_ok = True
                        else:
                            sp_route = subprocess.run(
                                ["sudo", "ip", "route", "replace", f"{speed_ip}/32", "dev", tun_device, "table", table_id],
                                capture_output=True, text=True, timeout=5,
                            )
                            speed_route_ok = sp_route.returncode == 0
                        if speed_route_ok:
                            sp_check = subprocess.run(
                                ["ip", "-4", "route", "get", speed_ip, "oif", tun_device],
                                capture_output=True, text=True, timeout=5,
                            )
                            speed_route_ok = sp_check.returncode == 0 and bool(
                                re.search(rf"\bdev\s+{re.escape(tun_device)}\b", sp_check.stdout)
                            )
                    else:
                        if speed_ip == route_ip:
                            speed_route_ok = True
                        else:
                            sp_route = subprocess.run(
                                ["sudo", "ip", "route", "add", f"{speed_ip}/32", "dev", tun_device],
                                capture_output=True, text=True, timeout=5,
                            )
                            if sp_route.returncode == 0:
                                speed_route_added = True
                                speed_route_ok = True
                        if speed_route_ok:
                            sp_check = subprocess.run(
                                ["ip", "-4", "route", "get", speed_ip],
                                capture_output=True, text=True, timeout=5,
                            )
                            speed_route_ok = sp_check.returncode == 0 and bool(
                                re.search(rf"\bdev\s+{re.escape(tun_device)}\b", sp_check.stdout)
                            )
                    if speed_route_ok:
                        down_mbps, up_mbps = run_tunnel_speedtest(
                            tun_device, speed_ip, isolated_tun, temp_dir, safe_env
                        )
                        item["download_mbps"] = down_mbps
                        item["upload_mbps"] = up_mbps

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
            else:
                if speed_route_added and speed_ip and speed_ip != route_ip:
                    try:
                        subprocess.run(
                            ["sudo", "ip", "route", "del", f"{speed_ip}/32"],
                            capture_output=True, timeout=5,
                        )
                    except Exception:
                        pass
                if route_added and route_ip:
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


def _e2e_candidate_priority_key(server: dict, prev_servers: dict) -> tuple:
    """Order E2E candidates so proven stable servers are verified before new or chronically flapping endpoints."""
    sid = str(server.get("id") or "")
    entry = prev_servers.get(sid, {}) if isinstance(prev_servers, dict) else {}
    hist = str(entry.get("h", "")) if isinstance(entry, dict) else ""
    checks = len(hist)
    up_ratio = (hist.count("1") / checks) if checks > 0 else 0.0

    if checks >= 3 and up_ratio >= 0.75 and hist.endswith("1"):
        tier = 0
        stability_rank = (-round(up_ratio, 3), -min(checks, 24))
    elif checks >= 3 and up_ratio < 0.50:
        tier = 2
        stability_rank = (-round(up_ratio, 3), 0)
    else:
        tier = 1
        stability_rank = (0.0, 0)

    return (
        tier,
        stability_rank[0],
        stability_rank[1],
        0 if server.get("_has_tls_key") else 1,
        server.get("ping_ms", float("inf")),
    )


def run_end_to_end_checks(
    healthy_servers: list,
    prev_history: dict | None = None,
    untested_ids_out: set | None = None,
):
    """Run parallel time-bounded E2E checks across all publishable source/protocol groups."""
    if os.environ.get("RUN_E2E_TESTS", "1").strip().lower() in {"0", "false", "no"}:
        print("VPN E2E checks disabled by RUN_E2E_TESTS.")
        return healthy_servers
    if not healthy_servers:
        print("VPN E2E checks skipped: no health-checked servers.")
        return healthy_servers
    if not install_openvpn_client():
        if E2E_REQUIRE_VERIFIED:
            msg = (
                "VPN E2E checks required (E2E_REQUIRE_VERIFIED=1), but OpenVPN client installation failed; "
                "failing closed to refuse publishing unverified servers."
            )
            print(msg)
            if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
                print(f"::error::{msg}")
            return []
        print("VPN E2E checks skipped because the OpenVPN client is unavailable; continuing unverified (E2E_REQUIRE_VERIFIED=0).")
        return healthy_servers

    prev_servers_map = (
        prev_history.get("servers", {})
        if isinstance(prev_history, dict) and isinstance(prev_history.get("servers"), dict)
        else {}
    )

    grouped = {}
    for server in healthy_servers:
        if server.get("_publishable", True) and server.get("protocol") in {"tcp", "udp"}:
            key = (str(server.get("source", "")).lower(), server["protocol"])
            grouped.setdefault(key, []).append(server)

    groups = sorted(grouped.items())
    overall_start = time.monotonic()
    overall_deadline = overall_start + max(0.0, E2E_TIME_BUDGET_SECONDS)
    workers = max(1, int(E2E_MAX_WORKERS))

    # Build per-group ordered candidate queues (proven high-uptime + TLS-keyed + lowest ping first).
    group_queues = {}
    group_targets = {}
    group_stats = {}
    for (source, proto), candidates in groups:
        ordered = sorted(
            candidates,
            key=lambda x: _e2e_candidate_priority_key(x, prev_servers_map),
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

    # Resolve egress and speedtest check IPs once so parallel workers do not hammer DNS.
    shared_egress_ip = None
    try:
        shared_egress_ip = socket.gethostbyname("api.ipify.org")
    except OSError:
        shared_egress_ip = None

    shared_speed_ip = None
    if E2E_SPEEDTEST_ENABLED:
        try:
            shared_speed_ip = socket.gethostbyname(E2E_SPEEDTEST_HOST)
        except OSError:
            shared_speed_ip = None

    attempted_ids = set()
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
                if server.get("id"):
                    attempted_ids.add(server["id"])

            _E2E_THREAD_LOCAL.slot_id = slot_id
            _E2E_THREAD_LOCAL.egress_ip = shared_egress_ip
            _E2E_THREAD_LOCAL.speed_ip = shared_speed_ip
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
            _E2E_THREAD_LOCAL.speed_ip = None
            slot_pool.put(slot_id)

    if workers == 1:
        for group_key, server in interleaved:
            _run_one(group_key, server)
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_run_one, group_key, server) for group_key, server in interleaved]
            for fut in futures:
                fut.result()

    if untested_ids_out is not None:
        for srv in healthy_servers:
            sid = srv.get("id")
            if sid and sid not in attempted_ids:
                untested_ids_out.add(sid)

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
        elif stats["attempts"] == 0:
            print(
                f"{source.upper()} E2E GROUP UNTESTED ({proto.upper()}): "
                "time/attempt budget exhausted before first candidate."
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
    """Load rolling uptime history and GeoIP cache from previous run; return empty state if missing/invalid."""
    empty = {"max_window": HISTORY_MAX_RUNS, "last_updated_unix": 0, "servers": {}, "geo_cache": {}}
    if not path or not os.path.isfile(path):
        return empty
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        servers = data.get("servers", {})
        if not isinstance(servers, dict):
            return empty
        cleaned = {}
        for sid, entry in servers.items():
            if not isinstance(sid, str) or not isinstance(entry, dict):
                continue
            hist = "".join(ch for ch in str(entry.get("h", "")) if ch in {"0", "1"})[-HISTORY_MAX_RUNS:]
            if hist:
                item_state = {
                    "h": hist,
                    "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
                }
                last_down = int(entry.get("last_down_unix", 0) or 0)
                if last_down > 0:
                    item_state["last_down_unix"] = last_down
                cleaned[sid] = item_state
        raw_geo_cache = data.get("geo_cache", {})
        return {
            "max_window": HISTORY_MAX_RUNS,
            "last_updated_unix": int(data.get("last_updated_unix", 0) or 0),
            "servers": cleaned,
            "geo_cache": raw_geo_cache if isinstance(raw_geo_cache, dict) else {},
        }
    except Exception:
        return empty


def load_previous_snapshot_meta(path: str) -> dict:
    """Load previous published servers_meta.json snapshot for fleet-drop comparison."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("servers"), list):
            return {}
        return data
    except Exception:
        return {}


def _infer_source_from_id(server_id: str) -> str:
    sid = str(server_id or "").strip().lower()
    if sid.startswith("riseup_"):
        return "riseup"
    return "vpngate"


def check_fleet_drop_safety(
    publishable_servers: list,
    prev_meta: dict | None = None,
    prev_history: dict | None = None,
    now_unix: int | None = None,
) -> tuple[bool, str]:
    """Fail-closed fleet guard enforcing MIN_SERVERS_THRESHOLD, relative retention ratio, and active-provider wipeout check."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    current_count = len(publishable_servers)
    if current_count < MIN_SERVERS_THRESHOLD:
        return (
            False,
            f"Safety guard triggered: only {current_count} publishable live servers found "
            f"(minimum required: {MIN_SERVERS_THRESHOLD}). Skipping output generation to keep existing data.",
        )

    allow_override = ALLOW_LARGE_SERVER_DROP or (
        os.environ.get("ALLOW_LARGE_SERVER_DROP", "").strip().lower() in {"1", "true", "yes"}
    )
    if allow_override:
        return True, ""

    prev_total = 0
    prev_updated_unix = 0
    prev_by_source: Counter = Counter()

    if isinstance(prev_meta, dict) and isinstance(prev_meta.get("servers"), list) and prev_meta["servers"]:
        prev_servers_list = [s for s in prev_meta["servers"] if isinstance(s, dict)]
        prev_total = len(prev_servers_list)
        prev_updated_unix = int(prev_meta.get("last_updated_unix", 0) or 0)
        for srv in prev_servers_list:
            src = str(srv.get("source") or _infer_source_from_id(srv.get("id", ""))).strip().lower()
            if src:
                prev_by_source[src] += 1
    elif isinstance(prev_history, dict) and isinstance(prev_history.get("servers"), dict):
        prev_updated_unix = int(prev_history.get("last_updated_unix", 0) or 0)
        for sid, entry in prev_history["servers"].items():
            if isinstance(entry, dict) and str(entry.get("h", "")).endswith("1"):
                prev_total += 1
                prev_by_source[_infer_source_from_id(sid)] += 1

    if prev_total <= 0:
        return True, ""

    if prev_updated_unix > 0 and (now - prev_updated_unix) > DROP_GUARD_MAX_STALE_SECONDS:
        return True, ""

    min_baseline_for_ratio = max(10, MIN_SERVERS_THRESHOLD * 2)
    if prev_total >= min_baseline_for_ratio and MIN_SERVER_RETENTION_RATIO > 0:
        min_expected = max(MIN_SERVERS_THRESHOLD, int(math.ceil(prev_total * MIN_SERVER_RETENTION_RATIO)))
        if current_count < min_expected:
            return (
                False,
                f"Safety guard triggered: sudden fleet drop from {prev_total} to {current_count} servers "
                f"(minimum required retention: {min_expected} at ratio {MIN_SERVER_RETENTION_RATIO:.2f}). "
                "Skipping output generation to keep existing data.",
            )

    curr_by_source = Counter(str(s.get("source", "")).strip().lower() for s in publishable_servers)
    for approved_src in ("vpngate", "riseup"):
        prev_src_count = prev_by_source.get(approved_src, 0)
        if prev_src_count >= PROVIDER_WIPEOUT_MIN_PREV and curr_by_source.get(approved_src, 0) == 0:
            return (
                False,
                f"Safety guard triggered: previously active source '{approved_src}' dropped from "
                f"{prev_src_count} to 0 live servers. Skipping output generation to keep existing data.",
            )

    return True, ""


def compute_server_score(server: dict) -> int:
    """Compute a 0-100 quality score balancing rolling uptime (30), runner RTT (25), E2E verification (15), stability (15), and throughput (15)."""
    ping_ms = server.get("ping_ms")
    if isinstance(ping_ms, (int, float)) and ping_ms > 0:
        if ping_ms <= 50:
            ping_pts = 25.0
        elif ping_ms >= MAX_PING_MS:
            ping_pts = 0.0
        else:
            span = max(1.0, float(MAX_PING_MS - 50))
            ping_pts = 25.0 * (1.0 - (float(ping_ms) - 50.0) / span)
    else:
        ping_pts = 0.0

    loss_pct = float(server.get("packet_loss_percent", 0.0) or 0.0)
    jitter_ms = float(server.get("jitter_ms", 0.0) or 0.0)
    loss_penalty = min(12.0, max(0.0, loss_pct) * 0.25)
    jitter_penalty = min(6.0, max(0.0, jitter_ms - 10.0) * 0.1)
    stability_pts = max(0.0, 15.0 - loss_penalty - jitter_penalty)

    uptime_pct = float(server.get("uptime_percent", 0.0) or 0.0)
    uptime_checks = int(server.get("uptime_checks", 0) or 0)
    if uptime_checks <= 0:
        uptime_pts = 18.0
    elif uptime_checks < 5:
        # Smoothly blend from neutral starter score (18 pts) toward observed uptime (30 pts max) as samples grow.
        weight = uptime_checks / 5.0
        uptime_pts = 18.0 * (1.0 - weight) + (uptime_pct / 100.0 * 30.0) * weight
    else:
        uptime_pts = (uptime_pct / 100.0) * 30.0

    if server.get("e2e_verified"):
        handshake_ms = server.get("e2e_handshake_ms")
        if isinstance(handshake_ms, (int, float)) and handshake_ms > 0:
            if handshake_ms <= 2000:
                handshake_bonus = 5.0
            elif handshake_ms >= 12000:
                handshake_bonus = 0.0
            else:
                handshake_bonus = 5.0 * (1.0 - (float(handshake_ms) - 2000.0) / 10000.0)
        else:
            handshake_bonus = 4.0
        e2e_pts = 10.0 + handshake_bonus
    else:
        e2e_pts = 0.0

    measured_down = float(server.get("download_mbps") or 0.0)
    effective_speed = measured_down if measured_down > 0 else float(server.get("speed_mbps", 0.0) or 0.0)
    if effective_speed > 0:
        speed_pts = min(15.0, (effective_speed / 50.0) * 15.0)
    else:
        # Providers like RiseupVPN do not report advertised CSV Mbps; assign fair baseline.
        speed_pts = 9.0

    return max(0, min(100, int(round(ping_pts + stability_pts + uptime_pts + e2e_pts + speed_pts))))


def apply_history_and_scores(
    servers: list,
    prev_history: dict,
    now_unix: int | None = None,
    geo_cache: dict | None = None,
    untested_ids: set | None = None,
) -> dict:
    """Update rolling uptime history (preserving budget-skipped untested servers) and attach uptime & score fields."""
    ts = int(time.time()) if now_unix is None else int(now_unix)
    window = max(1, int(HISTORY_MAX_RUNS))
    prev_dict = prev_history if isinstance(prev_history, dict) else {}
    prev_servers = prev_dict.get("servers", {}) if isinstance(prev_dict.get("servers"), dict) else {}
    prev_updated = int(prev_dict.get("last_updated_unix", 0) or 0)
    is_rapid_rerun = prev_updated > 0 and 0 <= (ts - prev_updated) < MIN_HISTORY_SAMPLE_INTERVAL_SECONDS
    skipped_untested = set(untested_ids) if untested_ids else set()

    live_ids = {s["id"] for s in servers}
    next_servers = {}

    for server in servers:
        sid = server["id"]
        prev_entry = prev_servers.get(sid, {}) if isinstance(prev_servers.get(sid), dict) else {}
        old_hist = str(prev_entry.get("h", ""))
        prev_down = int(prev_entry.get("last_down_unix", 0) or 0)
        pruned_after_last_full = prev_updated > 0 and prev_down > prev_updated and old_hist.endswith("0")
        if is_rapid_rerun and old_hist and not pruned_after_last_full:
            new_hist = (old_hist[:-1] + "1")[-window:]
        else:
            new_hist = (old_hist + "1")[-window:]
        checks = len(new_hist)
        up = new_hist.count("1")
        server["uptime_percent"] = round((up / checks) * 100.0, 1) if checks else 100.0
        server["uptime_checks"] = checks
        server["score"] = compute_server_score(server)
        next_entry = {"h": new_hist, "last_seen_unix": ts}
        if prev_down > 0:
            next_entry["last_down_unix"] = prev_down
        next_servers[sid] = next_entry

    for sid, entry in prev_servers.items():
        if sid in live_ids or not isinstance(entry, dict):
            continue
        old_hist = str(entry.get("h", ""))
        last_down = int(entry.get("last_down_unix", 0) or 0)
        if sid in skipped_untested:
            # Healthy server was skipped only because E2E time/attempt budget ran out; do not mark fake '0' outage.
            preserved_hist = old_hist[-window:]
            if "1" in preserved_hist:
                next_entry = {
                    "h": preserved_hist,
                    "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
                }
                if last_down > 0:
                    next_entry["last_down_unix"] = last_down
                next_servers[sid] = next_entry
            continue

        already_recorded_by_prune = prev_updated > 0 and last_down > prev_updated and old_hist.endswith("0")
        if already_recorded_by_prune:
            new_hist = old_hist[-window:]
        elif is_rapid_rerun and old_hist:
            new_hist = (old_hist[:-1] + "0")[-window:]
            last_down = ts
        else:
            new_hist = (old_hist + "0")[-window:]
            last_down = ts
        if "1" in new_hist:
            next_entry = {
                "h": new_hist,
                "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
            }
            if last_down > 0:
                next_entry["last_down_unix"] = last_down
            next_servers[sid] = next_entry

    active_geo_cache = geo_cache if isinstance(geo_cache, dict) else prev_dict.get("geo_cache", {})
    result = {
        "max_window": window,
        "last_updated_unix": prev_updated if is_rapid_rerun else ts,
        "servers": next_servers,
    }
    if isinstance(active_geo_cache, dict) and active_geo_cache:
        result["geo_cache"] = active_geo_cache
    return result


def process_server(item):
    now_unix = int(time.time())
    cert_info = extract_ovpn_cert_expiry(item["ovpn_text"])
    if cert_info["cert_not_after_unix"] is not None and cert_info["cert_not_after_unix"] <= now_unix:
        return None
    has_tls_key = bool(item.get("has_tls_key", False))
    quality = measure_endpoint_quality(
        item["ip"],
        item["port"],
        item["protocol"],
        has_tls_key=has_tls_key,
    )
    if not quality["alive"] or quality["ping_ms"] is None:
        return None
    ping_ms = quality["ping_ms"]
    leak_info = inspect_profile_leak_protection(item["ovpn_text"])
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
        "jitter_ms": quality["jitter_ms"],
        "packet_loss_percent": quality["packet_loss_percent"],
        "speed_mbps": float(item.get("speed_mbps", 0.0) or 0.0),
        "download_mbps": None,
        "upload_mbps": None,
        "source": item["source"],
        "_publishable": bool(item.get("publishable", True)),
        "_has_tls_key": has_tls_key,
        "username": item.get("username", ""),
        "password": item.get("password", ""),
        "config_path": config_path,
        "config_url": f"{CDN_BASE_URL}/{config_path}",
        "client_ping": build_client_ping_config(item["ip"], item["port"], item["protocol"], has_tls_key),
        "e2e_verified": False,
        "e2e_handshake_ms": None,
        "e2e_ping_ms": None,
        "tls_version": None,
        "tls_cipher": None,
        "data_cipher": None,
        "exit_ip": None,
        "dns_leak_protected": leak_info["dns_leak_protected"],
        "ipv6_leak_protected": leak_info["ipv6_leak_protected"],
        "last_verified_unix": verified_unix,
        "cert_not_after_unix": cert_info["cert_not_after_unix"],
        "client_cert_not_after_unix": cert_info["client_cert_not_after_unix"],
        "ca_cert_not_after_unix": cert_info["ca_cert_not_after_unix"],
        "uptime_percent": 100.0,
        "uptime_checks": 1,
        "score": 0,
        "_ovpn_text": item["ovpn_text"],
    }


CONFIG_PATH_RE = re.compile(r"^configs/[A-Za-z0-9._-]+\.ovpn$")


def validate_output_bundle(
    bundle_dir: str,
    min_servers: int = 1,
    require_sha256: bool = True,
    require_e2e_verified: bool = False,
) -> dict:
    """Fail-closed bundle integrity validator shared by collector, pruner, and publish workflows."""
    root = os.path.abspath(bundle_dir)
    if not os.path.isdir(root) or os.path.islink(root):
        raise ValueError(f"Bundle root is missing or a symlink: {bundle_dir}")
    for dp, dn, fn in os.walk(root):
        for entry in fn + dn:
            if os.path.islink(os.path.join(dp, entry)):
                raise ValueError("Refusing to publish bundle containing symlinks.")

    meta_file = os.path.join(root, "servers_meta.json")
    full_file = os.path.join(root, "servers.json")
    if not os.path.isfile(meta_file) or not os.path.isfile(full_file):
        raise FileNotFoundError("Bundle missing servers_meta.json or servers.json")

    with open(meta_file, encoding="utf-8") as f:
        meta = json.load(f)
    with open(full_file, encoding="utf-8") as f:
        full = json.load(f)

    if not isinstance(meta, dict) or not isinstance(full, dict):
        raise ValueError("Manifest payload must be a JSON object")
    meta_servers = meta.get("servers")
    full_servers = full.get("servers")
    if not isinstance(meta_servers, list) or not isinstance(full_servers, list):
        raise ValueError("Manifest 'servers' field must be a list")

    if len(meta_servers) < int(min_servers):
        raise ValueError(f"Server count {len(meta_servers)} is below minimum threshold {min_servers}")
    if len(meta_servers) != len(full_servers):
        raise ValueError(
            f"Manifest parity mismatch: servers_meta={len(meta_servers)} vs servers={len(full_servers)}"
        )
    if int(meta.get("total_servers", -1)) != len(meta_servers) or int(full.get("total_servers", -1)) != len(full_servers):
        raise ValueError("Manifest total_servers field does not match servers list length")

    meta_ids = [s.get("id") for s in meta_servers if isinstance(s, dict)]
    full_ids = [s.get("id") for s in full_servers if isinstance(s, dict)]
    if len(meta_ids) != len(meta_servers) or meta_ids != full_ids:
        raise ValueError("Manifest server ID list mismatch between servers_meta.json and servers.json")

    configs_root = os.path.join(root, "configs")
    seen_paths = set()
    for srv in meta_servers:
        src = str(srv.get("source", "")).strip().lower()
        if src not in {"vpngate", "riseup"}:
            raise ValueError(f"Non-approved source in bundle: {srv.get('source')!r}")
        if require_e2e_verified and srv.get("e2e_verified") is not True:
            raise ValueError(f"Unverified server {srv.get('id')!r} rejected under require_e2e_verified")
        cp = str(srv.get("config_path") or "")
        if not CONFIG_PATH_RE.match(cp):
            raise ValueError(f"Invalid config_path: {cp!r}")
        target = os.path.abspath(os.path.join(root, cp))
        if not target.startswith(configs_root + os.sep) or not os.path.isfile(target) or os.path.islink(target):
            raise ValueError(f"Missing or invalid config file: {cp!r}")
        with open(target, "rb") as cf:
            raw_bytes = cf.read()
        if not raw_bytes:
            raise ValueError(f"Empty OpenVPN config file: {cp!r}")
        expected_sha = str(srv.get("config_sha256") or "").strip().lower()
        if require_sha256 or expected_sha:
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            if expected_sha != actual_sha:
                raise ValueError(f"SHA-256 mismatch for {cp}: expected {expected_sha!r}, got {actual_sha!r}")
        seen_paths.add(cp)

    return {"total_servers": len(meta_servers), "validated_configs": len(seen_paths)}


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
        cp = str(server.get("config_path") or "")
        if not CONFIG_PATH_RE.match(cp):
            raise ValueError(f"Invalid config_path: {cp!r}")
        # Embedded client keys are required by these providers' OpenVPN profiles.
    parent_dir = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".onevpn-staging-", dir=parent_dir)
    backup_dir = None
    try:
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
            ovpn_file = os.path.abspath(os.path.join(staging_dir, server["config_path"]))
            if not ovpn_file.startswith(os.path.abspath(configs_dir) + os.sep):
                raise ValueError(f"Refusing out-of-bounds config write: {server['config_path']!r}")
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

        validate_output_bundle(
            staging_dir,
            min_servers=1 if meta_servers else 0,
            require_sha256=True,
        )

        if os.path.exists(output_dir):
            backup_dir = output_dir + ".backup-" + str(os.getpid())
            os.replace(output_dir, backup_dir)
        os.replace(staging_dir, output_dir)
        if backup_dir and os.path.exists(backup_dir):
            shutil.rmtree(backup_dir)
    except Exception:
        if backup_dir and os.path.exists(backup_dir) and not os.path.exists(output_dir):
            os.replace(backup_dir, output_dir)
        raise
    finally:
        if os.path.exists(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)


def pre_resolve_candidate_hosts(raw_candidates) -> None:
    """Resolve unique non-IPv4 candidate hostnames concurrently so dead domains cannot block sequentially."""
    pending_hosts = set()
    for item in raw_candidates:
        ovpn_text = item.get("ovpn_text", "") if isinstance(item, dict) else ""
        match = REMOTE_RE.search(ovpn_text)
        if not match:
            continue
        raw_host = match.group(1).strip()
        if not raw_host or is_valid_ipv4(raw_host):
            continue
        with _dns_lock:
            cached = raw_host in _dns_cache
        if not cached:
            pending_hosts.add(raw_host)

    if len(pending_hosts) > 1:
        workers = max(1, min(MAX_WORKERS, len(pending_hosts)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            list(executor.map(resolve_host, sorted(pending_hosts)))


def _candidate_dedup_rank(item: dict, source_priority: dict, now_unix: int) -> tuple:
    ovpn_text = item.get("ovpn_text", "")
    cert_info = extract_ovpn_cert_expiry(ovpn_text)
    expiry = cert_info.get("cert_not_after_unix")
    is_expired = 1 if (expiry is not None and expiry <= now_unix) else 0
    is_tap = 1 if re.search(r"(?im)^\s*(?:--)?dev(?:-type)?\s+tap\b", ovpn_text) else 0
    prio = source_priority.get(str(item.get("source", "")).lower(), 99)
    try:
        speed = float(item.get("speed_mbps", 0.0) or 0.0)
    except (TypeError, ValueError):
        speed = 0.0
    return (is_expired, is_tap, prio, -speed)


def deduplicate_candidates(raw_candidates):
    """Keep one record per endpoint, preferring valid certificates, approved providers, and higher throughput."""
    pre_resolve_candidate_hosts(raw_candidates)
    source_priority = {"vpngate": 0, "riseup": 1}
    now_unix = int(time.time())
    unique_map = {}
    rank_map = {}
    for item in raw_candidates:
        ip, port, proto, has_tls_key = extract_server_endpoint(item["ovpn_text"])
        if not ip:
            continue
        key = (ip, port, proto)
        rank = _candidate_dedup_rank(item, source_priority, now_unix)
        old_rank = rank_map.get(key)
        if old_rank is None or rank < old_rank:
            item.update({
                "ip": ip,
                "port": port,
                "protocol": proto,
                "has_tls_key": has_tls_key,
                "ovpn_text": pin_remote_ip(item["ovpn_text"], ip, port),
            })
            unique_map[key] = item
            rank_map[key] = rank
    return unique_map


def main():
    # Step 1: Load prior rolling history and snapshot baseline first so they guide E2E priority & safety guards.
    history_path = HISTORY_INPUT_PATH or os.environ.get("HISTORY_INPUT_PATH", "")
    prev_meta_path = PREV_META_PATH or os.environ.get("PREV_META_PATH", "")
    prev_history = load_uptime_history(history_path)
    prev_meta = load_previous_snapshot_meta(prev_meta_path)

    # Step 2: Scrape approved first-party providers independently.
    raw_candidates = []
    source_fetchers = [
        ("VPNGate", fetch_vpngate),
        ("RiseupVPN", fetch_riseup),
    ]
    for source_name, fetcher in source_fetchers:
        try:
            fetched = fetcher()
            for candidate in fetched:
                raw_text = candidate.get("ovpn_text", "")
                candidate["requires_auth"] = bool(candidate.get("requires_auth", re.search(
                    r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", raw_text
                )))
                candidate.setdefault("username", "")
                candidate.setdefault("password", "")
            raw_candidates.extend(fetched)
            print(f"{source_name}: source completed with {len(fetched)} profiles")
        except Exception as exc:
            print(f"{source_name} source failed independently: {exc}")

    raw_counts = Counter(item["source"] for item in raw_candidates)
    print(f"Fetched raw candidates by source: {dict(raw_counts)}")

    # Step 3: Concurrent DNS pre-resolution and cert/speed-aware deduplication.
    deduped_map = deduplicate_candidates(raw_candidates)

    # Step 4: Strict OpenVPN allowlist sanitization & IP pinning only on unique surviving endpoints.
    unique_map = {}
    for key, candidate in deduped_map.items():
        try:
            patched = patch_ovpn_config(candidate["ovpn_text"], candidate["requires_auth"])
            candidate["ovpn_text"] = pin_remote_ip(patched, candidate["ip"], candidate["port"])
            unique_map[key] = candidate
        except ValueError:
            continue

    print(f"Checking health for {len(unique_map)} unique endpoints (TCP + UDP)...")
    healthy_servers = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        for res in executor.map(process_server, unique_map.values()):
            if res:
                healthy_servers.append(res)

    live_counts = Counter(s["source"] for s in healthy_servers)
    print(f"Live servers by source: {dict(live_counts)}")

    # Filter unpublishable and high-latency (> MAX_PING_MS) endpoints BEFORE E2E so E2E budget is never wasted.
    eligible_servers = filter_max_ping_servers(
        [server for server in healthy_servers if server.get("_publishable", True)]
    )

    untested_e2e_ids: set[str] = set()
    publishable_servers = run_end_to_end_checks(
        eligible_servers,
        prev_history=prev_history,
        untested_ids_out=untested_e2e_ids,
    )
    publishable_servers = filter_max_ping_servers(
        [server for server in publishable_servers if server.get("_publishable", True)]
    )

    source_counts = Counter(str(server.get("source", "")).lower() for server in publishable_servers)
    print("Per-source publishable servers: " + ", ".join(f"{label}={source_counts.get(slug, 0)}" for label, slug in (("VPNGate", "vpngate"), ("RiseupVPN", "riseup"))))

    safety_ok, safety_message = check_fleet_drop_safety(
        publishable_servers,
        prev_meta=prev_meta,
        prev_history=prev_history,
    )
    if not safety_ok:
        print(safety_message)
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            print(f"::error::{safety_message}")
        return 2

    print(f"Running GeoIP lookup for {len(publishable_servers)} publishable live servers...")
    updated_geo_cache = enrich_with_geoip(publishable_servers, geo_cache=prev_history.get("geo_cache"))

    next_history = apply_history_and_scores(
        publishable_servers,
        prev_history,
        geo_cache=updated_geo_cache,
        untested_ids=untested_e2e_ids,
    )

    publishable_servers.sort(
        key=lambda x: (not x.get("e2e_verified", False), -x.get("score", 0), x["ping_ms"], x.get("id", ""))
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
