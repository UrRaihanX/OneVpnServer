"""Fast TCP/UDP OpenVPN control-channel health probing, quality metrics, and ping filtering."""

import os
import socket
import time

from .config import CDN_BASE_URL, HEALTH_CHECK_TIMEOUT, HEALTH_PROBE_SAMPLES, MAX_PING_MS
from .net import (
    country_code_to_emoji,
    country_code_to_flag_url,
    make_server_id,
    normalize_country_code,
)
from .ovpn import extract_ovpn_cert_expiry, inspect_profile_leak_protection


def check_tcp_health(ip: str, port: int, has_tls_key: bool = False):
    """Check TCP reachability; TLS-keyed listeners cannot answer unauthenticated probes."""
    start_time = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=HEALTH_CHECK_TIMEOUT) as sock:
            connect_ping_ms = max(1, int((time.monotonic() - start_time) * 1000))
            if has_tls_key:
                return True, connect_ping_ms
            sock.settimeout(HEALTH_CHECK_TIMEOUT)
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

            opcode = (response[0] >> 3) & 0x1F
            if opcode not in (4, 8):
                return False, None

            return True, connect_ping_ms
    except Exception:
        return False, None


def check_udp_health(ip: str, port: int, has_tls_key: bool = False):
    """Check UDP reachability without treating a successful send as a response."""
    if has_tls_key:
        return check_tcp_health(ip, port, has_tls_key=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(min(HEALTH_CHECK_TIMEOUT, 1.5))
    try:
        sock.connect((ip, port))
        session_id = os.urandom(8)
        for attempt in range(3):
            start_time = time.monotonic()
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


def filter_max_ping_servers(servers: list):
    """Keep only records with a measured ping at or below MAX_PING_MS."""
    kept = [x for x in servers if isinstance(x.get("ping_ms"), (int, float)) and 0 < x["ping_ms"] <= MAX_PING_MS]
    if len(kept) != len(servers):
        print(f"Excluded {len(servers) - len(kept)} server(s) above MAX_PING_MS={MAX_PING_MS} or without valid latency.")
    return kept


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
