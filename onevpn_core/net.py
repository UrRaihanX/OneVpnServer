"""IPv4 validation, concurrent DNS resolution, country normalization, and endpoint extraction."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import socket

from .config import (
    INVALID_COUNTRY_CODES,
    IPV4_RE,
    MAX_WORKERS,
    NON_PUBLIC_IPV4_NETWORKS,
    PROTO_RE,
    REMOTE_RE,
    TLS_KEY_RE,
    _dns_cache,
    _dns_lock,
)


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


def is_valid_ipv4(host: str) -> bool:
    match = IPV4_RE.match(host)
    if not match:
        return False
    return all(0 <= int(part) <= 255 for part in match.groups())


def is_routable_ipv4(host: str) -> bool:
    """Return False for private, loopback, link-local, CGNAT, multicast, or reserved IPv4."""
    if not is_valid_ipv4(host):
        return False
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return not any(addr in net for net in NON_PUBLIC_IPV4_NETWORKS)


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
