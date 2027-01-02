"""Approved VPN provider collectors (VPNGate CSV, RiseupVPN LEAP v3, CoopVPN LEAP v5, AutoOVPN 9xN/auto-ovpn, VPNBook, and ServerSource Ryaan066/ServerSource)."""

import base64
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
from io import BytesIO, StringIO
import ipaddress
import json
import os
import re
import tarfile
import time
from urllib.parse import quote, urlparse
import zipfile
import requests

from .config import (
    AUTOOVPN_MAX_ARCHIVE_BYTES,
    AUTOOVPN_MAX_SERVERS,
    AUTOOVPN_REPO,
    AUTOOVPN_TIMEOUT_SECONDS,
    HEADERS,
    MAX_OVPN_BYTES,
    PROTO_RE,
    REMOTE_RE,
    SERVERSOURCE_BRANCH,
    SERVERSOURCE_MAX_ARCHIVE_BYTES,
    SERVERSOURCE_MAX_SERVERS,
    SERVERSOURCE_REPO,
    SERVERSOURCE_SUBDIR,
    SERVERSOURCE_TIMEOUT_SECONDS,
    VPNBOOK_API_URL,
    VPNBOOK_MAX_PAGE_BYTES,
    VPNBOOK_MAX_WORKERS,
    VPNBOOK_PAGE_URL,
    VPNBOOK_PROTOCOLS,
    VPNBOOK_TIMEOUT_SECONDS,
)
from .net import is_routable_ipv4, normalize_country_code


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
                    if speed_mbps < 0:
                        speed_mbps = 0.0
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


_LEAP_SKIPPED_OPENVPN_OPTIONS = frozenset({
    "client", "dev", "proto", "remote", "auth-user-pass",
    "script-security", "up", "down", "ca", "cert", "key",
    "resolv-retry", "nobind", "persist-key", "persist-tun",
    "remote-cert-tls", "auth-nocache", "key-direction",
})

_PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.S,
)
_PEM_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----.*?"
    r"-----END (?:PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----",
    re.S,
)


def _extract_tagged_pem(
    bundle_text: str,
    tag: str,
    pattern: re.Pattern,
    *,
    require_tag: bool = False,
) -> str | None:
    tagged = re.search(rf"<{tag}>(.*?)</{tag}>", bundle_text, re.IGNORECASE | re.S)
    if tagged:
        search_space = tagged.group(1)
    elif require_tag:
        return None
    else:
        search_space = bundle_text
    match = pattern.search(search_space)
    return match.group(0).strip() if match else None


def _build_leap_ovpn_text(
    host: str,
    port: int,
    proto: str,
    openvpn_options: dict,
    ca_pem: str,
    client_cert: str,
    client_key: str,
    *,
    default_udp_mssfix: int | None = None,
) -> str:
    lines = [
        "client", "dev tun",
        f"proto {proto}-client" if proto == "tcp" else "proto udp",
        f"remote {host} {port}",
        "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
        "remote-cert-tls server", "auth-nocache",
    ]
    has_mssfix = False
    for option, value in openvpn_options.items():
        name = str(option).strip().lower().replace("_", "-")
        if not name or name in _LEAP_SKIPPED_OPENVPN_OPTIONS:
            continue
        if name == "mssfix":
            has_mssfix = True
        if isinstance(value, bool):
            if value:
                lines.append(name)
        elif isinstance(value, (list, tuple)):
            for option_value in value:
                if option_value is not None and str(option_value).strip():
                    lines.append(f"{name} {option_value}")
        elif value is not None:
            text_val = str(value).strip()
            if text_val:
                lines.append(f"{name} {text_val}")
            elif name == "float":
                lines.append("float")

    if proto == "udp" and not has_mssfix and default_udp_mssfix:
        lines.append(f"mssfix {int(default_udp_mssfix)}")

    lines.extend([
        "<ca>", ca_pem, "</ca>",
        "<cert>", client_cert, "</cert>",
        "<key>", client_key, "</key>",
    ])
    return "\n".join(lines) + "\n"


def _leap_v5_port_sort_key(port: int) -> tuple[int, int]:
    if port == 1194:
        return (0, port)
    if port == 443:
        return (1, port)
    return (2, port)


def _fetch_leap_v5_provider(
    provider_name: str,
    api_uri: str,
    api_version: str,
    ca_cert_uri: str,
    source_slug: str,
) -> list[dict]:
    """Fetch OpenVPN profiles from a LEAP v5 (Menshen) provider."""
    api_base = api_uri if api_uri.endswith("/api") else f"{api_uri}/api"
    api_root = f"{api_base}/{api_version}"
    _validate_leap_https_url(api_root, f"{provider_name} api_root")

    service_response = requests.get(
        f"{api_root}/service", headers=HEADERS, timeout=(8, 30), verify=True,
    )
    service_response.raise_for_status()
    _assert_safe_leap_response(service_response, f"{provider_name} /service")
    service = service_response.json()
    if not isinstance(service, dict):
        raise ValueError(f"{provider_name} /service response is not an object")

    locations = service.get("locations", {}) or {}
    if not isinstance(locations, dict):
        locations = {}
    locations_lower = {str(k).strip().lower(): v for k, v in locations.items() if isinstance(v, dict)}
    openvpn_options = service.get("openvpn_configuration", {}) or {}
    if not isinstance(openvpn_options, dict):
        raise ValueError(f"{provider_name} openvpn_configuration is not an object")

    gateways_response = requests.get(
        f"{api_root}/gateways", headers=HEADERS, timeout=(8, 30), verify=True,
    )
    gateways_response.raise_for_status()
    _assert_safe_leap_response(gateways_response, f"{provider_name} /gateways")
    gateways = gateways_response.json()
    if not isinstance(gateways, list) or not gateways:
        raise ValueError(f"{provider_name} API returned no gateways")

    cert_response = requests.get(
        f"{api_root}/openvpn/cert", headers=HEADERS, timeout=(8, 30), verify=True,
    )
    cert_response.raise_for_status()
    _assert_safe_leap_response(cert_response, f"{provider_name} /openvpn/cert")
    cert_bundle = cert_response.text

    ca_pem = _extract_tagged_pem(cert_bundle, "ca", _PEM_CERT_BLOCK_RE, require_tag=True)
    has_inline_ca_tag = ca_pem is not None
    if not ca_pem and ca_cert_uri:
        _validate_leap_https_url(ca_cert_uri, f"{provider_name} ca_cert_uri")
        ca_response = requests.get(ca_cert_uri, headers=HEADERS, timeout=(8, 25), verify=True)
        ca_response.raise_for_status()
        _assert_safe_leap_response(ca_response, f"{provider_name} ca_cert_uri")
        ca_text = ca_response.text.strip()
        if "-----BEGIN CERTIFICATE-----" in ca_text:
            ca_pem = ca_text
    if not ca_pem:
        raise ValueError(f"{provider_name} did not return a CA PEM certificate")

    client_cert = _extract_tagged_pem(
        cert_bundle, "cert", _PEM_CERT_BLOCK_RE, require_tag=has_inline_ca_tag
    )
    client_key = _extract_tagged_pem(cert_bundle, "key", _PEM_KEY_BLOCK_RE)
    if not client_cert or not client_key:
        raise ValueError(
            f"{provider_name} /openvpn/cert response lacks a PEM certificate or supported private key"
        )

    # Group flat Menshen gateway records by (host, transport) and pick one preferred port per protocol.
    grouped: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for gateway in gateways:
        if not isinstance(gateway, dict):
            continue
        if str(gateway.get("type", "")).strip().lower() != "openvpn":
            continue
        if gateway.get("healthy") is False or gateway.get("overloaded") is True:
            continue
        proto = str(gateway.get("transport", "")).strip().lower()
        if proto not in {"udp", "tcp"}:
            continue
        host = str(gateway.get("ip_addr") or gateway.get("ip_address") or gateway.get("host") or "").strip()
        if not host:
            continue
        try:
            port = int(gateway.get("port"))
            if not (1 <= port <= 65535):
                continue
        except (TypeError, ValueError):
            continue
        location = str(gateway.get("location") or "Unknown").strip() or "Unknown"
        grouped.setdefault((host, proto), []).append((port, location))

    candidates = []
    for (host, proto), entries in sorted(grouped.items()):
        entries.sort(key=lambda item: _leap_v5_port_sort_key(item[0]))
        port, location = entries[0]
        location_info = locations.get(location) or locations_lower.get(location.lower()) or {}
        if not isinstance(location_info, dict):
            location_info = {}
        country = str(
            location_info.get("display_name") or location_info.get("name") or location or "Unknown"
        ).strip() or "Unknown"
        country_code = normalize_country_code(location_info.get("country_code"))
        ovpn_text = _build_leap_ovpn_text(
            host=host,
            port=port,
            proto=proto,
            openvpn_options=openvpn_options,
            ca_pem=ca_pem,
            client_cert=client_cert,
            client_key=client_key,
            default_udp_mssfix=1300,
        )
        candidates.append({
            "ovpn_text": ovpn_text,
            "country": country,
            "country_code": country_code,
            "source": source_slug,
            "username": "",
            "password": "",
            "requires_auth": False,
            "publishable": True,
        })
    return candidates


def fetch_leap_provider(provider_name: str, provider_url: str, source_slug: str):
    """Discover a LEAP provider (v3 or v5 Menshen) dynamically and build Android-compatible OpenVPN profiles."""
    candidates = []
    try:
        _validate_leap_https_url(provider_url, f"{provider_name} provider_url")
        provider_response = requests.get(provider_url, headers=HEADERS, timeout=(8, 20), verify=True)
        provider_response.raise_for_status()
        _assert_safe_leap_response(provider_response, f"{provider_name} provider_url")
        provider = provider_response.json()

        api_uri = str(provider["api_uri"]).rstrip("/")
        api_version = str(provider.get("api_version", "3") or "3").strip("/")
        ca_cert_uri = str(provider.get("ca_cert_uri") or "").strip()
        _validate_leap_https_url(api_uri, f"{provider_name} api_uri")

        if api_version == "5":
            candidates = _fetch_leap_v5_provider(
                provider_name=provider_name,
                api_uri=api_uri,
                api_version=api_version,
                ca_cert_uri=ca_cert_uri,
                source_slug=source_slug,
            )
            print(f"{provider_name}: collected {len(candidates)} OpenVPN gateway profiles")
            return candidates

        _validate_leap_https_url(ca_cert_uri, f"{provider_name} ca_cert_uri")

        ca_response = requests.get(ca_cert_uri, headers=HEADERS, timeout=(8, 25), verify=True)
        ca_response.raise_for_status()
        _assert_safe_leap_response(ca_response, f"{provider_name} ca_cert_uri")
        ca_pem = ca_response.text.strip()
        if "-----BEGIN CERTIFICATE-----" not in ca_pem:
            raise ValueError(f"{provider_name} CA endpoint did not return a PEM certificate")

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

        cert_response = requests.get(
            f"{api_root}/cert", headers=HEADERS, timeout=(8, 30), verify=True,
        )
        cert_response.raise_for_status()
        _assert_safe_leap_response(cert_response, f"{provider_name} /cert")
        cert_bundle = cert_response.text
        client_cert = _extract_tagged_pem(cert_bundle, "cert", _PEM_CERT_BLOCK_RE)
        client_key = _extract_tagged_pem(cert_bundle, "key", _PEM_KEY_BLOCK_RE)
        if not client_cert or not client_key:
            raise ValueError(
                f"{provider_name} /cert response lacks a PEM certificate or supported private key"
            )

        locations = service.get("locations", {}) or {}
        openvpn_options = service.get("openvpn_configuration", {}) or {}
        if not isinstance(openvpn_options, dict):
            raise ValueError(f"{provider_name} openvpn_configuration is not an object")

        for gateway in gateways:
            capabilities = gateway.get("capabilities", {}) or {}
            transports = capabilities.get("transport", []) or []
            openvpn_transports = [item for item in transports if str(item.get("type", "")).lower() == "openvpn"]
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

                ovpn_text = _build_leap_ovpn_text(
                    host=host,
                    port=valid_ports[0],
                    proto=proto,
                    openvpn_options=openvpn_options,
                    ca_pem=ca_pem,
                    client_cert=client_cert,
                    client_key=client_key,
                )
                candidates.append({
                    "ovpn_text": ovpn_text,
                    "country": country,
                    "country_code": country_code,
                    "source": source_slug,
                    "username": "",
                    "password": "",
                    "requires_auth": False,
                    "publishable": True,
                })

        print(f"{provider_name}: collected {len(candidates)} OpenVPN gateway profiles")
    except Exception as exc:
        print(f"{provider_name} Error: {exc}")
    return candidates


def fetch_riseup():
    return fetch_leap_provider(
        "RiseupVPN", "https://riseup.net/provider.json", "riseup"
    )


def fetch_coopvpn():
    return fetch_leap_provider(
        "CoopVPN", "https://beta.coopvpn.net/provider.json", "coopvpn"
    )


def _normalize_ovpn_remote_port(text: str) -> str:
    """Ensure separate `remote <host>` + `port <N>` lines are normalized to `remote <host> <N>`."""
    if not isinstance(text, str) or REMOTE_RE.search(text):
        return text
    port_match = re.search(r"(?im)^\s*(?:r?port)\s+(\d{1,5})\b", text)
    if not port_match:
        return text
    port_val = int(port_match.group(1))
    if not (1 <= port_val <= 65535):
        return text
    return re.sub(
        r"(?im)^(\s*remote\s+[^\s#;]+)(\s*(?:[#;].*)?)$",
        rf"\1 {port_val}\2",
        text,
        count=1,
    )


def _looks_like_ovpn_config(text: str) -> bool:
    if not isinstance(text, str):
        return False
    stripped = _normalize_ovpn_remote_port(text).strip()
    if not stripped:
        return False
    if len(stripped.encode("utf-8", errors="ignore")) > MAX_OVPN_BYTES:
        return False
    prefix = stripped[:256].lower()
    if prefix.startswith("<!doctype") or prefix.startswith("<html") or prefix.startswith("<?xml"):
        return False
    if not REMOTE_RE.search(stripped):
        return False
    return bool(re.search(r"(?im)^\s*(?:client|dev\s+tun|proto\s+(?:tcp|udp)|<ca>)\b", stripped))


def _parse_ovpn_raw_endpoint(ovpn_text: str) -> tuple[str | None, int | None, str]:
    match = REMOTE_RE.search(ovpn_text)
    if not match:
        return None, None, "udp"
    host = match.group(1).strip().lower()
    try:
        port = int(match.group(2))
    except (TypeError, ValueError):
        return None, None, "udp"
    if not host or not (1 <= port <= 65535):
        return None, None, "udp"
    proto = match.group(3).lower() if match.group(3) else ""
    if not proto:
        pm = PROTO_RE.search(ovpn_text)
        proto = pm.group(1).lower() if pm else "udp"
    proto = "tcp" if proto.startswith("tcp") else "udp"
    return host, port, proto


def _detect_ovpn_auth(ovpn_text: str, upstream_name: str = "") -> tuple[bool, str, str]:
    """Detect whether an OpenVPN profile needs `auth-user-pass` and known public credentials."""
    has_active_auth = bool(re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text))
    lower_text = ovpn_text.lower()
    lower_upstream = str(upstream_name or "").strip().lower()
    is_softether_vpngate = (
        "softether vpn" in lower_text
        or "vpngateclientcert" in lower_text
        or bool(re.search(r"(?im)^\s*[#;]\s*auth-user-pass(?:\s|$)", ovpn_text))
        or "vpngate" in lower_upstream
    )
    if is_softether_vpngate or has_active_auth:
        return True, "vpn", "vpn"
    return False, "", ""


def _parse_github_repo_spec(repo_spec: str) -> tuple[str, str] | None:
    raw = str(repo_spec or "").strip()
    if not raw:
        return None
    if raw.startswith("https://"):
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().lower()
        if host not in {"github.com", "www.github.com"}:
            return None
        parts = [p for p in parsed.path.strip("/").split("/") if p]
    else:
        parts = [p for p in raw.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    owner = parts[0].strip()
    repo = parts[1].strip()
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repo):
        return None
    if owner in {".", ".."} or repo in {".", ".."}:
        return None
    return owner, repo


def _resolve_github_zip_urls(owner: str, repo: str, timeout_sec: float) -> list[str]:
    """Resolve a public GitHub repository to its default-branch codeload ZIP URL (with main/master fallback)."""
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    req_headers = {
        **HEADERS,
        "Accept": "application/vnd.github+json",
    }
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_token:
        req_headers["Authorization"] = f"Bearer {gh_token}"
    try:
        resp = requests.get(api_url, headers=req_headers, timeout=(8, min(15.0, timeout_sec)), verify=True)
        if resp.status_code == 200:
            _assert_safe_leap_response(resp, f"GitHub repo {owner}/{repo}")
            info = resp.json()
            branch = str((info or {}).get("default_branch") or "").strip()
            if (
                branch
                and re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch)
                and ".." not in branch
                and not branch.startswith("/")
                and not branch.endswith("/")
            ):
                return [f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}"]
        elif resp.status_code == 404:
            return []
    except Exception:
        pass
    return [
        f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/main",
        f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/master",
    ]


def _download_bytes_bounded(url: str, headers: dict, timeout_sec: float, max_bytes: int, label: str) -> tuple[int, bytes | None]:
    """Download an HTTPS resource with strict redirect validation and byte-size cap."""
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=headers, timeout=(8, timeout_sec), verify=True, stream=True)
    status = int(getattr(resp, "status_code", 0) or 0)
    if status != 200:
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            close_fn()
        return status, None
    try:
        _assert_safe_leap_response(resp, label)
        iter_fn = getattr(resp, "iter_content", None)
        if callable(iter_fn):
            chunks = []
            total = 0
            for chunk in iter_fn(chunk_size=65536):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="ignore")
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"{label} exceeded max size ({max_bytes} bytes)")
                chunks.append(chunk)
            return 200, b"".join(chunks)
        raw = getattr(resp, "content", None)
        if raw is None:
            raw = str(getattr(resp, "text", "") or "").encode("utf-8", errors="ignore")
        if len(raw) > max_bytes:
            raise ValueError(f"{label} exceeded max size ({max_bytes} bytes)")
        return 200, raw
    finally:
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            close_fn()


def _extract_ovpn_entries_from_bytes(
    data: bytes,
    filename: str = "",
    *,
    max_depth: int = 2,
    max_files: int = 2000,
    max_total_bytes: int = 50 * 1024 * 1024,
) -> list[tuple[str, bytes, str]]:
    """Safely unpack ZIP/TAR/GZIP containers or direct .ovpn bytes in memory with zip-bomb bounds."""
    extracted: list[tuple[str, bytes, str]] = []
    state = {"files": 0, "bytes": 0}

    def _walk(blob: bytes, name: str, depth: int) -> None:
        if not blob or depth > max_depth:
            return
        state["files"] += 1
        if state["files"] > max_files:
            return

        is_zip = blob.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
        is_gzip = blob.startswith(b"\x1f\x8b")
        is_tar = len(blob) > 265 and blob[257:262] == b"ustar"

        if is_zip and depth < max_depth:
            try:
                with zipfile.ZipFile(BytesIO(blob)) as zf:
                    for info in zf.infolist():
                        if state["files"] >= max_files or state["bytes"] >= max_total_bytes:
                            break
                        is_dir = info.is_dir() if hasattr(info, "is_dir") else info.filename.endswith("/")
                        if is_dir:
                            continue
                        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                            continue
                        member_name = info.filename.replace("\\", "/").lstrip("/")
                        lower_member = member_name.lower()
                        is_nested_archive = lower_member.endswith((".zip", ".tar.gz", ".tgz", ".gz", ".tar"))
                        is_ovpn_candidate = lower_member.endswith((".ovpn", ".conf"))
                        if not is_ovpn_candidate and not is_nested_archive:
                            continue
                        member_limit = AUTOOVPN_MAX_ARCHIVE_BYTES if is_nested_archive else MAX_OVPN_BYTES
                        if info.file_size > member_limit or (state["bytes"] + info.file_size) > max_total_bytes:
                            continue
                        with zf.open(info, "r") as mf:
                            member_bytes = mf.read(member_limit + 1)
                        if len(member_bytes) > member_limit:
                            continue
                        state["bytes"] += len(member_bytes)
                        _walk(member_bytes, member_name, depth + 1)
            except Exception:
                return
            return

        if is_gzip and depth < max_depth:
            try:
                with gzip.GzipFile(fileobj=BytesIO(blob)) as gf:
                    limit = AUTOOVPN_MAX_ARCHIVE_BYTES
                    decompressed = gf.read(limit + 1)
                if len(decompressed) <= limit and (state["bytes"] + len(decompressed)) <= max_total_bytes:
                    state["bytes"] += len(decompressed)
                    inner = name[:-3] if name.lower().endswith(".gz") else f"{name}.out"
                    _walk(decompressed, inner, depth + 1)
            except Exception:
                return
            return

        if is_tar and depth < max_depth:
            try:
                with tarfile.open(fileobj=BytesIO(blob), mode="r:*") as tf:
                    for member in tf.getmembers():
                        if state["files"] >= max_files or state["bytes"] >= max_total_bytes:
                            break
                        if not member.isfile():
                            continue
                        member_name = member.name.replace("\\", "/").lstrip("/")
                        if not member_name.lower().endswith((".ovpn", ".conf")):
                            continue
                        if member.size > MAX_OVPN_BYTES or (state["bytes"] + member.size) > max_total_bytes:
                            continue
                        extracted_f = tf.extractfile(member)
                        if extracted_f is None:
                            continue
                        member_bytes = extracted_f.read(MAX_OVPN_BYTES + 1)
                        if len(member_bytes) <= MAX_OVPN_BYTES:
                            state["bytes"] += len(member_bytes)
                            _walk(member_bytes, member_name, depth + 1)
            except Exception:
                return
            return

        if len(blob) > MAX_OVPN_BYTES:
            return
        text = _normalize_ovpn_remote_port(
            blob.decode("utf-8-sig", errors="ignore").replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
        )
        if _looks_like_ovpn_config(text):
            extracted.append((name, blob, text))

    _walk(data, filename, 0)
    return extracted


def _natural_filename_sort_key(filename: str) -> list:
    parts = re.split(r"(\d+)", str(filename or "").lower())
    return [(0, int(p)) if p.isdigit() else (1, p) for p in parts]


def _infer_country_code_from_filename(filename: str) -> str:
    base = os.path.basename(str(filename or ""))
    stem = re.sub(r"\.(?:ovpn|conf)$", "", base, flags=re.IGNORECASE)
    match = re.search(r"(?:^|[_.-])([A-Za-z]{2})$", stem)
    if match:
        return normalize_country_code(match.group(1))
    return "XX"


def fetch_autoovpn():
    """Fetch OpenVPN profiles from the public 9xN/auto-ovpn GitHub repository archive."""
    candidates = []
    repo_spec = str(os.environ.get("AUTOOVPN_REPO", AUTOOVPN_REPO) or "").strip()
    parsed = _parse_github_repo_spec(repo_spec)
    if parsed is None:
        print(f"AutoOVPN: invalid AUTOOVPN_REPO {repo_spec!r}; skipping.")
        return candidates

    owner, repo = parsed
    max_servers = max(1, int(os.environ.get("AUTOOVPN_MAX_SERVERS", str(AUTOOVPN_MAX_SERVERS))))
    max_archive_bytes = max(
        MAX_OVPN_BYTES,
        int(os.environ.get("AUTOOVPN_MAX_ARCHIVE_BYTES", str(AUTOOVPN_MAX_ARCHIVE_BYTES))),
    )
    timeout_sec = max(5.0, float(os.environ.get("AUTOOVPN_TIMEOUT_SECONDS", str(AUTOOVPN_TIMEOUT_SECONDS))))

    try:
        zip_urls = _resolve_github_zip_urls(owner, repo, timeout_sec)
        zip_bytes = None
        for zip_url in zip_urls:
            status, payload = _download_bytes_bounded(
                zip_url,
                dict(HEADERS),
                timeout_sec,
                max_archive_bytes,
                f"AutoOVPN archive {owner}/{repo}",
            )
            if status == 404:
                continue
            if status == 200 and payload:
                zip_bytes = payload
                break
            break

        if not zip_bytes:
            print(f"AutoOVPN: could not download archive from {owner}/{repo}.")
            return candidates

        entries = sorted(
            _extract_ovpn_entries_from_bytes(zip_bytes, f"{repo}.zip"),
            key=lambda item: _natural_filename_sort_key(item[0]),
        )
        seen_endpoints = set()
        for member_name, _, ovpn_text in entries:
            host, port, proto = _parse_ovpn_raw_endpoint(ovpn_text)
            if not host or not port:
                continue
            ep_key = (host, port, proto)
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)

            requires_auth, username, password = _detect_ovpn_auth(ovpn_text)
            candidates.append({
                "speed_mbps": 0.0,
                "ovpn_text": ovpn_text,
                "country": "Unknown",
                "country_code": _infer_country_code_from_filename(member_name),
                "source": "autoovpn",
                "username": username,
                "password": password,
                "requires_auth": requires_auth,
                "publishable": True,
            })
            if len(candidates) >= max_servers:
                break

        print(f"AutoOVPN ({owner}/{repo}): collected {len(candidates)} OpenVPN profiles")
    except Exception as exc:
        print(f"AutoOVPN Error: {exc}")
    return candidates


def _is_valid_github_branch(branch: str) -> bool:
    raw = str(branch or "").strip()
    if not raw or not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", raw):
        return False
    if ".." in raw or raw.startswith("/") or raw.endswith("/") or "//" in raw:
        return False
    return not any(seg in {"", ".", ".."} for seg in raw.split("/"))


def _matches_archive_subdir(member_name: str, subdir: str) -> bool:
    clean_subdir = str(subdir or "").strip().strip("/").lower()
    if not clean_subdir:
        return True
    norm = str(member_name or "").replace("\\", "/").lstrip("/").lower()
    prefix = f"{clean_subdir}/"
    if norm.startswith(prefix):
        return True
    if "/" in norm:
        rel = norm.split("/", 1)[1]
        if rel.startswith(prefix):
            return True
    return False


def fetch_serversource():
    """Fetch OpenVPN profiles from the public Ryaan066/ServerSource configs/ovpn branch archive."""
    candidates = []
    repo_spec = str(os.environ.get("SERVERSOURCE_REPO", SERVERSOURCE_REPO) or "").strip()
    parsed = _parse_github_repo_spec(repo_spec)
    if parsed is None:
        print(f"ServerSource: invalid SERVERSOURCE_REPO {repo_spec!r}; skipping.")
        return candidates

    branch = str(os.environ.get("SERVERSOURCE_BRANCH", SERVERSOURCE_BRANCH) or "").strip()
    if not _is_valid_github_branch(branch):
        print(f"ServerSource: invalid SERVERSOURCE_BRANCH {branch!r}; skipping.")
        return candidates

    subdir = str(os.environ.get("SERVERSOURCE_SUBDIR", SERVERSOURCE_SUBDIR) or "").strip().strip("/")
    owner, repo = parsed

    try:
        raw_max_servers = str(os.environ.get("SERVERSOURCE_MAX_SERVERS", "") or "").strip()
        max_servers = max(0, int(raw_max_servers if raw_max_servers != "" else SERVERSOURCE_MAX_SERVERS))
        raw_max_archive = str(os.environ.get("SERVERSOURCE_MAX_ARCHIVE_BYTES", "") or "").strip()
        max_archive_bytes = max(MAX_OVPN_BYTES, int(raw_max_archive or SERVERSOURCE_MAX_ARCHIVE_BYTES))
        raw_timeout = str(os.environ.get("SERVERSOURCE_TIMEOUT_SECONDS", "") or "").strip()
        timeout_sec = max(5.0, float(raw_timeout or SERVERSOURCE_TIMEOUT_SECONDS))

        zip_url = f"https://codeload.github.com/{owner}/{repo}/zip/refs/heads/{branch}"
        status, zip_bytes = _download_bytes_bounded(
            zip_url,
            dict(HEADERS),
            timeout_sec,
            max_archive_bytes,
            f"ServerSource archive {owner}/{repo}@{branch}",
        )
        if status != 200 or not zip_bytes:
            print(f"ServerSource: could not download archive from {owner}/{repo}@{branch} (HTTP {status}).")
            return candidates

        entries = sorted(
            _extract_ovpn_entries_from_bytes(zip_bytes, f"{repo}.zip"),
            key=lambda item: _natural_filename_sort_key(item[0]),
        )
        seen_endpoints = set()
        for member_name, _, ovpn_text in entries:
            if subdir and not _matches_archive_subdir(member_name, subdir):
                continue
            host, port, proto = _parse_ovpn_raw_endpoint(ovpn_text)
            if not host or not port:
                continue
            ep_key = (host, port, proto)
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)

            requires_auth, username, password = _detect_ovpn_auth(ovpn_text, upstream_name=f"{owner}/{repo}")
            candidates.append({
                "speed_mbps": 0.0,
                "ovpn_text": ovpn_text,
                "country": "Unknown",
                "country_code": _infer_country_code_from_filename(member_name),
                "source": "serversource",
                "username": username,
                "password": password,
                "requires_auth": requires_auth,
                "publishable": True,
            })
            if max_servers > 0 and len(candidates) >= max_servers:
                break

        print(f"ServerSource ({owner}/{repo}@{branch}): collected {len(candidates)} OpenVPN profiles")
    except Exception as exc:
        print(f"ServerSource Error: {exc}")
    return candidates


_VPNBOOK_HOST_RE = re.compile(r"^[a-z0-9-]{2,63}\.vpnbook\.com$", re.IGNORECASE)
_VPNBOOK_PROTOCOL_RE = re.compile(r"^(?:tcp|udp)\d{1,5}$", re.IGNORECASE)
_VPNBOOK_FAQ_CRED_RE = re.compile(
    r"Username\s*:\s*([A-Za-z0-9._-]{2,64})\s*\.\s*Password\s*:\s*([^\s<>\"'\\.,;]{2,64})",
    re.IGNORECASE,
)
_VPNBOOK_RSC_USER_RE = re.compile(
    r'\\?"children\\?"\s*:\s*\\?"Username\\?".{0,400}?\\?"code\\?".{0,250}?\\?"children\\?"\s*:\s*\\?"([^"\\]{2,64})\\?"',
    re.IGNORECASE | re.S,
)
_VPNBOOK_RSC_PASS_RE = re.compile(
    r'\\?"children\\?"\s*:\s*\\?"Password\\?".{0,400}?\\?"code\\?".{0,250}?\\?"children\\?"\s*:\s*\\?"([^"\\]{2,64})\\?"',
    re.IGNORECASE | re.S,
)
_VPNBOOK_HTML_USER_RE = re.compile(
    r">\s*Username\s*</[^>]+>.{0,400}?<code[^>]*>\s*([^<\s]{2,64})\s*</code>",
    re.IGNORECASE | re.S,
)
_VPNBOOK_HTML_PASS_RE = re.compile(
    r">\s*Password\s*</[^>]+>.{0,400}?<code[^>]*>\s*([^<\s]{2,64})\s*</code>",
    re.IGNORECASE | re.S,
)


def _is_safe_vpnbook_credential(value: str) -> bool:
    text = str(value or "").strip()
    if not text or len(text) > 64:
        return False
    return all(33 <= ord(ch) <= 126 and ch not in {"'", '"', "\\"} for ch in text)


def _normalize_vpnbook_country_code(raw_code: str) -> str:
    code = str(raw_code or "").strip().upper()
    if code == "UK":
        code = "GB"
    return normalize_country_code(code)


def _extract_vpnbook_credentials(html: str) -> tuple[str | None, str | None]:
    """Extract current VPNBook OpenVPN username and password from page HTML/RSC/JSON-LD."""
    if not isinstance(html, str) or not html:
        return None, None

    faq_match = _VPNBOOK_FAQ_CRED_RE.search(html)
    if faq_match:
        user = faq_match.group(1).strip()
        pwd = faq_match.group(2).strip()
        if _is_safe_vpnbook_credential(user) and _is_safe_vpnbook_credential(pwd):
            return user, pwd

    for user_re, pass_re in (
        (_VPNBOOK_RSC_USER_RE, _VPNBOOK_RSC_PASS_RE),
        (_VPNBOOK_HTML_USER_RE, _VPNBOOK_HTML_PASS_RE),
    ):
        u_match = user_re.search(html)
        p_match = pass_re.search(html)
        if u_match and p_match:
            user = u_match.group(1).strip()
            pwd = p_match.group(1).strip()
            if _is_safe_vpnbook_credential(user) and _is_safe_vpnbook_credential(pwd):
                return user, pwd

    return None, None


def _extract_vpnbook_servers(html: str) -> list[dict]:
    """Extract VPNBook OpenVPN server definitions from Next.js RSC JSON or fallback HTML hostnames."""
    if not isinstance(html, str) or not html:
        return []

    parsed_rows = []
    decoder = json.JSONDecoder()
    for pattern, unescape in (
        (r'\\"servers\\":(\[\{)', True),
        (r'"servers"\s*:\s*(\[\{)', False),
    ):
        for match in re.finditer(pattern, html):
            start_idx = match.start(1)
            chunk = html[start_idx : start_idx + 32768]
            if unescape:
                chunk = chunk.replace('\\"', '"').replace("\\\\", "\\")
            try:
                obj, _ = decoder.raw_decode(chunk)
            except Exception:
                continue
            if isinstance(obj, list) and obj and all(isinstance(item, dict) for item in obj):
                if any("hostname" in item for item in obj):
                    parsed_rows = obj
                    break
        if parsed_rows:
            break

    servers = []
    seen_hosts = set()
    for row in parsed_rows:
        hostname = str(row.get("hostname") or "").strip().lower()
        if not hostname or not _VPNBOOK_HOST_RE.fullmatch(hostname) or hostname in seen_hosts:
            continue
        raw_ip = str(row.get("ipAddress") or row.get("ip") or "").strip()
        ip_addr = raw_ip if (raw_ip and is_routable_ipv4(raw_ip)) else ""
        cc = _normalize_vpnbook_country_code(row.get("countryCode") or hostname[:2])
        country_name = str(row.get("countryName") or row.get("country") or "Unknown").strip() or "Unknown"
        seen_hosts.add(hostname)
        servers.append({
            "hostname": hostname,
            "ip": ip_addr,
            "country_code": cc,
            "country": country_name,
        })

    if servers:
        return servers

    # Fallback: discover *.vpnbook.com hostnames directly from rendered HTML/table.
    for host in re.findall(r"\b([a-z]{2}\d+\.vpnbook\.com)\b", html, flags=re.IGNORECASE):
        hostname = host.lower()
        if hostname in seen_hosts or not _VPNBOOK_HOST_RE.fullmatch(hostname):
            continue
        seen_hosts.add(hostname)
        servers.append({
            "hostname": hostname,
            "ip": "",
            "country_code": _normalize_vpnbook_country_code(hostname[:2]),
            "country": "Unknown",
        })
    return servers


def fetch_vpnbook():
    """Fetch OpenVPN profiles and live rotating credentials from VPNBook's official OpenVPN page & API."""
    candidates = []
    page_url = str(os.environ.get("VPNBOOK_PAGE_URL", VPNBOOK_PAGE_URL) or "").strip()
    api_url = str(os.environ.get("VPNBOOK_API_URL", VPNBOOK_API_URL) or "").strip()
    raw_protocols = os.environ.get("VPNBOOK_PROTOCOLS", ",".join(VPNBOOK_PROTOCOLS))
    protocols = [
        p.strip().lower()
        for p in str(raw_protocols or "").split(",")
        if p.strip() and _VPNBOOK_PROTOCOL_RE.fullmatch(p.strip())
    ]
    if not protocols:
        protocols = ["tcp443", "tcp80", "udp53", "udp25000"]

    timeout_sec = max(5.0, float(os.environ.get("VPNBOOK_TIMEOUT_SECONDS", str(VPNBOOK_TIMEOUT_SECONDS))))
    max_page_bytes = max(
        65536,
        int(os.environ.get("VPNBOOK_MAX_PAGE_BYTES", str(VPNBOOK_MAX_PAGE_BYTES))),
    )
    max_workers = max(1, min(12, int(os.environ.get("VPNBOOK_MAX_WORKERS", str(VPNBOOK_MAX_WORKERS)))))

    try:
        _validate_leap_https_url(page_url, "VPNBook page_url")
        _validate_leap_https_url(api_url, "VPNBook api_url")

        status, page_bytes = _download_bytes_bounded(
            page_url,
            dict(HEADERS),
            timeout_sec,
            max_page_bytes,
            "VPNBook OpenVPN page",
        )
        if status != 200 or not page_bytes:
            print(f"VPNBook: OpenVPN page returned HTTP {status}; skipping.")
            return candidates

        html = page_bytes.decode("utf-8", errors="ignore")
        username, password = _extract_vpnbook_credentials(html)
        if not username or not password:
            print("VPNBook: could not extract live username/password; failing closed.")
            return candidates

        servers = _extract_vpnbook_servers(html)
        if not servers:
            print("VPNBook: no OpenVPN servers discovered on page.")
            return candidates

        tasks = [(srv, proto) for srv in servers for proto in protocols]

        def _fetch_one(task):
            srv, proto = task
            query = f"hostname={quote(srv['hostname'], safe='')}&protocol={quote(proto, safe='')}"
            if srv["ip"]:
                query += f"&ip={quote(srv['ip'], safe='')}"
            sep = "&" if "?" in api_url else "?"
            profile_url = f"{api_url}{sep}{query}"
            p_status = 0
            payload = None
            for attempt in range(3):
                try:
                    p_status, payload = _download_bytes_bounded(
                        profile_url,
                        dict(HEADERS),
                        timeout_sec,
                        MAX_OVPN_BYTES,
                        f"VPNBook profile {srv['hostname']}/{proto}",
                    )
                except Exception:
                    return None
                if p_status == 200 and payload:
                    break
                if p_status in {429, 500, 502, 503, 504} and attempt < 2:
                    time.sleep(0.8 * (attempt + 1))
                    continue
                return None
            if p_status != 200 or not payload:
                return None
            text = _normalize_ovpn_remote_port(
                payload.decode("utf-8-sig", errors="ignore")
                .replace("\x00", "")
                .replace("\r\n", "\n")
                .replace("\r", "\n")
            )
            if not _looks_like_ovpn_config(text):
                return None
            return srv, text

        if max_workers == 1 or len(tasks) <= 1:
            results = [_fetch_one(t) for t in tasks]
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                results = list(executor.map(_fetch_one, tasks))

        seen_endpoints = set()
        for result in results:
            if not result:
                continue
            srv, ovpn_text = result
            host, port, proto = _parse_ovpn_raw_endpoint(ovpn_text)
            if not host or not port:
                continue
            ep_key = (host, port, proto)
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)

            candidates.append({
                "speed_mbps": 0.0,
                "ovpn_text": ovpn_text,
                "country": srv["country"],
                "country_code": srv["country_code"],
                "source": "vpnbook",
                "username": username,
                "password": password,
                "requires_auth": True,
                "publishable": True,
            })

        print(f"VPNBook: collected {len(candidates)} OpenVPN profiles ({len(servers)} servers)")
    except Exception as exc:
        print(f"VPNBook Error: {exc}")
    return candidates




