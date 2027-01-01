"""Runtime configuration, environment defaults, and shared regex/network constants."""

import ipaddress
import os
import re
import threading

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

GEO_PROVIDER = os.environ.get("GEO_PROVIDER", "ip-api").strip().lower()
GEO_HTTPS_PRIMARY_URL = os.environ.get("GEO_HTTPS_PRIMARY_URL", "https://ipwho.is/{ip}")
GEO_HTTPS_FALLBACK_URL = os.environ.get("GEO_HTTPS_FALLBACK_URL", "https://freeipapi.com/api/json/{ip}")
GEO_HTTPS_WORKERS = int(os.environ.get("GEO_HTTPS_WORKERS", "6"))
GEO_CACHE_TTL_SECONDS = int(os.environ.get("GEO_CACHE_TTL_SECONDS", str(7 * 86400)))
GEO_CACHE_MAX_ENTRIES = int(os.environ.get("GEO_CACHE_MAX_ENTRIES", "2000"))

GEO_URL = "http://ip-api.com/batch"
GEO_SINGLE_URL = "http://ip-api.com/json/{ip}"
GEO_SINGLE_MIN_INTERVAL = float(os.environ.get("GEO_SINGLE_MIN_INTERVAL", "1.4"))
GEO_FIELDS = (
    "status,message,query,continent,continentCode,country,countryCode,"
    "region,regionName,city,lat,lon,timezone,offset,isp,org,as,asname,"
    "mobile,proxy,hosting"
)
GEO_BATCH_SIZE = 100
GEO_MAX_RETRIES = int(os.environ.get("GEO_MAX_RETRIES", "4"))
GEO_MIN_INTERVAL = float(os.environ.get("GEO_MIN_INTERVAL", "4.2"))

MAX_OVPN_BYTES = 256 * 1024
APPROVED_SOURCES = frozenset({"vpngate", "riseup", "coopvpn", "autoovpn", "vpnbook", "vpngateserver"})
SHARED_INFRA_SOURCES = frozenset({"riseup", "coopvpn"})
CONFIG_PATH_RE = re.compile(r"^configs/[A-Za-z0-9._-]+\.ovpn$")

AUTOOVPN_REPO = os.environ.get("AUTOOVPN_REPO", "9xN/auto-ovpn").strip()
AUTOOVPN_MAX_SERVERS = int(os.environ.get("AUTOOVPN_MAX_SERVERS", "120"))
AUTOOVPN_MAX_ARCHIVE_BYTES = int(os.environ.get("AUTOOVPN_MAX_ARCHIVE_BYTES", str(25 * 1024 * 1024)))
AUTOOVPN_TIMEOUT_SECONDS = float(os.environ.get("AUTOOVPN_TIMEOUT_SECONDS", "30"))

VPNGATESERVER_REPO = os.environ.get("VPNGATESERVER_REPO", "Ryaan066/VPNGate-Server").strip()
VPNGATESERVER_BRANCH = os.environ.get("VPNGATESERVER_BRANCH", "configs/ovpn").strip()
VPNGATESERVER_SUBDIR = os.environ.get("VPNGATESERVER_SUBDIR", "ovpn").strip().strip("/")
VPNGATESERVER_MAX_SERVERS = int(os.environ.get("VPNGATESERVER_MAX_SERVERS", "300"))
VPNGATESERVER_MAX_ARCHIVE_BYTES = int(os.environ.get("VPNGATESERVER_MAX_ARCHIVE_BYTES", str(25 * 1024 * 1024)))
VPNGATESERVER_TIMEOUT_SECONDS = float(os.environ.get("VPNGATESERVER_TIMEOUT_SECONDS", "30"))

VPNBOOK_PAGE_URL = os.environ.get("VPNBOOK_PAGE_URL", "https://www.vpnbook.com/freevpn/openvpn").strip()
VPNBOOK_API_URL = os.environ.get("VPNBOOK_API_URL", "https://www.vpnbook.com/api/openvpn").strip()
VPNBOOK_PROTOCOLS = tuple(
    p.strip().lower()
    for p in os.environ.get("VPNBOOK_PROTOCOLS", "tcp443,tcp80,udp53,udp25000").split(",")
    if p.strip()
) or ("tcp443", "tcp80", "udp53", "udp25000")
VPNBOOK_TIMEOUT_SECONDS = float(os.environ.get("VPNBOOK_TIMEOUT_SECONDS", "20"))
VPNBOOK_MAX_PAGE_BYTES = int(os.environ.get("VPNBOOK_MAX_PAGE_BYTES", str(4 * 1024 * 1024)))
VPNBOOK_MAX_WORKERS = int(os.environ.get("VPNBOOK_MAX_WORKERS", "2"))




