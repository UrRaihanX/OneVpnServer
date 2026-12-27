"""Approved VPN provider collectors (VPNGate CSV, RiseupVPN LEAP v3, and PublicVPNList API/Export)."""

import base64
from collections import Counter
import csv
import gzip
import hashlib
from io import BytesIO, StringIO
import ipaddress
import os
import re
import tarfile
import time
from urllib.parse import urlparse
import zipfile
import requests

from .config import (
    HEADERS,
    MAX_OVPN_BYTES,
    PROTO_RE,
    PUBLICVPNLIST_API_BASE,
    PUBLICVPNLIST_EXPORT_URL,
    PUBLICVPNLIST_MAX_ARCHIVE_BYTES,
    PUBLICVPNLIST_MAX_PAGES,
    PUBLICVPNLIST_MAX_SERVERS,
    PUBLICVPNLIST_ONLY_VERIFIED_MATCHES,
    PUBLICVPNLIST_RESOLVE_GITHUB_SOURCES,
    PUBLICVPNLIST_TIMEOUT_SECONDS,
    REMOTE_RE,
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

        print(f"{provider_name}: collected {len(candidates)} OpenVPN gateway profiles")
    except Exception as exc:
        print(f"{provider_name} Error: {exc}")
    return candidates


def fetch_riseup():
    return fetch_leap_provider(
        "RiseupVPN", "https://riseup.net/provider.json", "riseup"
    )


def _is_publicvpnlist_host(url: str) -> bool:
    host = (urlparse(str(url or "").strip()).hostname or "").strip().lower()
    return host == "publicvpnlist.com" or host.endswith(".publicvpnlist.com")


def _clean_country_name(raw_name: str | None) -> str:
    cleaned = re.sub(r"\s*\(LOCAL Name:[^)]*\)", "", str(raw_name or "")).strip()
    return cleaned or "Unknown"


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
        or "autoovpn" in lower_upstream
    )
    if is_softether_vpngate:
        return True, "vpn", "vpn"
    if has_active_auth:
        return True, "vpn", "vpn"
    return False, "", ""


def _extract_github_owner_repo(url: str | None) -> tuple[str, str] | None:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme != "https":
        return None
    host = (parsed.hostname or "").strip().lower()
    if host not in {"github.com", "www.github.com", "raw.githubusercontent.com", "codeload.github.com"}:
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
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
            info = resp.json()
            branch = str((info or {}).get("default_branch") or "").strip()
            if branch and re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch):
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
                        # Skip UNIX symlinks stored in ZIP external_attr
                        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                            continue
                        member_name = info.filename.replace("\\", "/").lstrip("/")
                        lower_member = member_name.lower()
                        is_nested_archive = lower_member.endswith((".zip", ".tar.gz", ".tgz", ".gz", ".tar"))
                        is_ovpn_candidate = lower_member.endswith((".ovpn", ".conf"))
                        if not is_ovpn_candidate and not is_nested_archive:
                            continue
                        member_limit = PUBLICVPNLIST_MAX_ARCHIVE_BYTES if is_nested_archive else MAX_OVPN_BYTES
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
                    limit = PUBLICVPNLIST_MAX_ARCHIVE_BYTES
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


def _infer_country_code_from_filename(filename: str) -> str:
    base = os.path.basename(str(filename or ""))
    stem = re.sub(r"\.(?:ovpn|conf)$", "", base, flags=re.IGNORECASE)
    match = re.search(r"(?:^|[_.-])([A-Za-z]{2})$", stem)
    if match:
        return normalize_country_code(match.group(1))
    return "XX"


def _parse_retry_after_seconds(resp) -> float:
    raw = ""
    headers = getattr(resp, "headers", None)
    if headers:
        raw = str(headers.get("Retry-After") or headers.get("retry-after") or "").strip()
    try:
        return max(1.0, min(float(raw), 10.0))
    except (TypeError, ValueError):
        return 3.0


KNOWN_PUBLICVPNLIST_GITHUB_SOURCES = {
    "autoovpn": ("9xN", "auto-ovpn"),
}


def fetch_publicvpnlist():
    """Fetch verified OpenVPN servers via PublicVPNList's official export/API v1 and upstream archives.

    Follows the same compliant two-stage pipeline proven in Automated-File-Crawling:
    1. Fetches the complete verified OpenVPN snapshot from `openvpn-latest.json` (with `/api/v1/servers`
       pagination fallback) using `Authorization: Bearer $PUBLICVPNLIST_API_KEY`.
    2. Downloads any direct `config_download_url` links AND resolves public GitHub `.ovpn` archives
       referenced by PublicVPNList's `source_url` (e.g., `9xN/auto-ovpn`), cross-matching extracted
       `.ovpn` profiles by `(ip/hostname, port, proto)` and `config_sha256`.
    """
    candidates = []
    api_key = os.environ.get("PUBLICVPNLIST_API_KEY", "").strip()
    if not api_key:
        print("PublicVPNList: PUBLICVPNLIST_API_KEY not set; skipping.")
        return candidates

    api_base = str(os.environ.get("PUBLICVPNLIST_API_BASE", PUBLICVPNLIST_API_BASE) or "").strip().rstrip("/")
    export_url = str(os.environ.get("PUBLICVPNLIST_EXPORT_URL", PUBLICVPNLIST_EXPORT_URL) or "").strip()
    max_pages = max(1, int(os.environ.get("PUBLICVPNLIST_MAX_PAGES", str(PUBLICVPNLIST_MAX_PAGES))))
    max_servers = max(1, int(os.environ.get("PUBLICVPNLIST_MAX_SERVERS", str(PUBLICVPNLIST_MAX_SERVERS))))
    max_archive_bytes = max(
        MAX_OVPN_BYTES,
        int(os.environ.get("PUBLICVPNLIST_MAX_ARCHIVE_BYTES", str(PUBLICVPNLIST_MAX_ARCHIVE_BYTES))),
    )
    resolve_github = (
        os.environ.get(
            "PUBLICVPNLIST_RESOLVE_GITHUB_SOURCES",
            "1" if PUBLICVPNLIST_RESOLVE_GITHUB_SOURCES else "0",
        ).strip().lower()
        not in {"0", "false", "no"}
    )
    only_verified = (
        os.environ.get(
            "PUBLICVPNLIST_ONLY_VERIFIED_MATCHES",
            "1" if PUBLICVPNLIST_ONLY_VERIFIED_MATCHES else "0",
        ).strip().lower()
        in {"1", "true", "yes"}
    )
    timeout_sec = max(5.0, float(os.environ.get("PUBLICVPNLIST_TIMEOUT_SECONDS", str(PUBLICVPNLIST_TIMEOUT_SECONDS))))

    try:
        auth_headers = {
            **HEADERS,
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        all_records = []
        used_export = False

        # 1. Prefer the single-request official snapshot export (complete dataset + source_url, no pagination)
        if export_url:
            try:
                _validate_leap_https_url(export_url, "PublicVPNList export URL")
                exp_resp = requests.get(
                    export_url,
                    headers=auth_headers,
                    timeout=(8, timeout_sec),
                    verify=True,
                )
                if exp_resp.status_code == 429:
                    wait_sec = _parse_retry_after_seconds(exp_resp)
                    print(f"PublicVPNList: export rate limited; waiting {wait_sec:.1f}s before retry.")
                    time.sleep(wait_sec)
                    exp_resp = requests.get(
                        export_url,
                        headers=auth_headers,
                        timeout=(8, timeout_sec),
                        verify=True,
                    )
                if exp_resp.status_code in (401, 403):
                    err_code = ""
                    err_msg = ""
                    try:
                        err_obj = exp_resp.json().get("error") or {}
                        err_code = str(err_obj.get("code") or "")
                        err_msg = str(err_obj.get("message") or "")
                    except Exception:
                        pass
                    print(
                        f"PublicVPNList: authentication rejected (HTTP {exp_resp.status_code}"
                        f"{f', code={err_code}' if err_code else ''}{f': {err_msg}' if err_msg else ''})."
                    )
                    return candidates
                if exp_resp.status_code == 200:
                    _assert_safe_leap_response(exp_resp, "PublicVPNList export URL")
                    payload = exp_resp.json()
                    raw_rows = (
                        (payload.get("records") if "records" in payload else payload.get("data"))
                        if isinstance(payload, dict)
                        else None
                    )
                    if isinstance(raw_rows, list):
                        all_records = [item for item in raw_rows if isinstance(item, dict)]
                        used_export = True
            except Exception as exp_exc:
                print(f"PublicVPNList: export snapshot unavailable ({exp_exc}); falling back to /servers API.")

        # 2. Fallback to paginated /api/v1/servers if export was unavailable
        if not used_export:
            _validate_leap_https_url(api_base, "PublicVPNList API base")
            for page in range(1, max_pages + 1):
                url = f"{api_base}/servers"
                params = {
                    "protocol": "openvpn",
                    "status": "online",
                    "sort": "speed",
                    "order": "desc",
                    "per_page": 200,
                    "page": page,
                }
                resp = requests.get(
                    url,
                    params=params,
                    headers=auth_headers,
                    timeout=(8, timeout_sec),
                    verify=True,
                )
                if resp.status_code == 429:
                    wait_sec = _parse_retry_after_seconds(resp)
                    print(f"PublicVPNList: rate limited on page {page}; waiting {wait_sec:.1f}s before retry.")
                    time.sleep(wait_sec)
                    resp = requests.get(
                        url,
                        params=params,
                        headers=auth_headers,
                        timeout=(8, timeout_sec),
                        verify=True,
                    )
                if resp.status_code in (401, 403):
                    err_code = ""
                    err_msg = ""
                    try:
                        err_obj = resp.json().get("error") or {}
                        err_code = str(err_obj.get("code") or "")
                        err_msg = str(err_obj.get("message") or "")
                    except Exception:
                        pass
                    print(
                        f"PublicVPNList: authentication rejected (HTTP {resp.status_code}"
                        f"{f', code={err_code}' if err_code else ''}{f': {err_msg}' if err_msg else ''})."
                    )
                    return candidates
                if resp.status_code == 429:
                    print(f"PublicVPNList: still rate limited on page {page}; stopping pagination.")
                    break
                resp.raise_for_status()
                _assert_safe_leap_response(resp, "PublicVPNList /servers")
                payload = resp.json()
                page_records = payload.get("data") if isinstance(payload, dict) else None
                if not isinstance(page_records, list) or not page_records:
                    break
                all_records.extend(item for item in page_records if isinstance(item, dict))
                links = payload.get("links") if isinstance(payload, dict) else None
                if not isinstance(links, dict) or not links.get("next"):
                    break

        if not all_records:
            print("PublicVPNList: snapshot returned 0 online OpenVPN records.")
            return candidates

        # 3. Index verified PublicVPNList rows by (ip/hostname, port, proto) and config_sha256
        by_endpoint: dict[tuple[str, int, str], dict] = {}
        by_sha256: dict[str, dict] = {}
        direct_downloads: list[tuple[dict, str]] = []
        seen_direct_eps: set[tuple[str, int, str]] = set()
        github_repos: set[tuple[str, str]] = set()
        source_breakdown = Counter()

        for rec in all_records:
            src_label = str(rec.get("source_name") or "unknown").strip() or "unknown"
            source_breakdown[src_label] += 1

            raw_proto = str(rec.get("transport") or "udp").strip().lower()
            proto = "tcp" if raw_proto.startswith("tcp") else "udp"
            try:
                port = int(rec.get("port") or 0)
            except (TypeError, ValueError):
                port = 0

            if 1 <= port <= 65535:
                for host_field in ("ip", "hostname"):
                    h_val = str(rec.get(host_field) or "").strip().lower()
                    if h_val:
                        by_endpoint.setdefault((h_val, port, proto), rec)

            sha_val = str(rec.get("config_sha256") or "").strip().lower()
            if len(sha_val) == 64:
                by_sha256.setdefault(sha_val, rec)

            dl_url = str(rec.get("config_download_url") or "").strip()
            if dl_url:
                ep_key = (
                    str(rec.get("ip") or rec.get("hostname") or dl_url).strip().lower(),
                    port,
                    proto,
                )
                if ep_key not in seen_direct_eps:
                    seen_direct_eps.add(ep_key)
                    direct_downloads.append((rec, dl_url))

            if resolve_github:
                gh_pair = _extract_github_owner_repo(rec.get("source_url"))
                if gh_pair is not None:
                    github_repos.add(gh_pair)
                else:
                    known_pair = KNOWN_PUBLICVPNLIST_GITHUB_SOURCES.get(src_label.lower())
                    if known_pair is not None:
                        github_repos.add(known_pair)

        print(
            f"PublicVPNList: fetched {len(all_records)} online OpenVPN records via "
            f"{'export snapshot' if used_export else 'API v1'} "
            f"({len(direct_downloads)} direct URLs, {len(github_repos)} GitHub upstream repo(s), "
            f"sources={dict(source_breakdown.most_common(5))})"
        )

        staged_by_ep: dict[tuple[str, int, str], tuple[tuple, dict]] = {}
        verified_match_count = 0

        def _stage_profile(ovpn_text: str, raw_bytes: bytes, member_name: str, explicit_row: dict | None = None) -> None:
            nonlocal verified_match_count
            host, port, proto = _parse_ovpn_raw_endpoint(ovpn_text)
            if not host or not port:
                return

            matched_row = explicit_row
            if matched_row is None:
                raw_sha = hashlib.sha256(raw_bytes).hexdigest()
                norm_sha = hashlib.sha256(ovpn_text.strip().encode("utf-8", errors="ignore")).hexdigest()
                matched_row = (
                    by_sha256.get(raw_sha)
                    or by_sha256.get(norm_sha)
                    or by_endpoint.get((host, port, proto))
                )

            is_verified = matched_row is not None
            if only_verified and not is_verified:
                return

            raw_speed = None
            raw_latency = None
            upstream_name = ""
            cc = "XX"
            country = "Unknown"
            if matched_row is not None:
                raw_speed = matched_row.get("checker_measured_throughput_mbps")
                if raw_speed is None:
                    raw_speed = matched_row.get("speed_mbps")
                raw_latency = matched_row.get("checker_measured_tunnel_rtt_ms")
                if raw_latency is None:
                    raw_latency = matched_row.get("latency_ms")
                upstream_name = str(matched_row.get("source_name") or "")
                cc = normalize_country_code(matched_row.get("country_code"))
                country = _clean_country_name(matched_row.get("country_name") or matched_row.get("country"))

            if cc == "XX":
                cc = _infer_country_code_from_filename(member_name)

            try:
                speed_mbps = round(float(raw_speed or 0.0), 2)
                if speed_mbps < 0:
                    speed_mbps = 0.0
            except (TypeError, ValueError):
                speed_mbps = 0.0

            try:
                latency_sort = float(raw_latency) if raw_latency is not None and float(raw_latency) > 0 else 999999.0
            except (TypeError, ValueError):
                latency_sort = 999999.0

            requires_auth, username, password = _detect_ovpn_auth(ovpn_text, upstream_name)
            candidate = {
                "speed_mbps": speed_mbps,
                "ovpn_text": ovpn_text,
                "country": country,
                "country_code": cc,
                "source": "publicvpnlist",
                "username": username,
                "password": password,
                "requires_auth": requires_auth,
                "publishable": True,
            }
            rank = (0 if is_verified else 1, -speed_mbps, latency_sort, host, port, proto)
            ep_key = (host, port, proto)
            prev = staged_by_ep.get(ep_key)
            if prev is None or rank < prev[0]:
                if is_verified and (prev is None or prev[0][0] != 0):
                    verified_match_count += 1
                staged_by_ep[ep_key] = (rank, candidate)

        # 4. Download any direct config_download_url links returned by PublicVPNList
        direct_failures = 0
        for rec, download_url in direct_downloads[:max_servers]:
            req_headers = dict(HEADERS)
            if _is_publicvpnlist_host(download_url):
                req_headers["Authorization"] = f"Bearer {api_key}"
            try:
                status, raw_blob = _download_bytes_bounded(
                    download_url,
                    req_headers,
                    timeout_sec,
                    max_archive_bytes,
                    "PublicVPNList config_download_url",
                )
            except Exception:
                direct_failures += 1
                continue
            if status == 429:
                print("PublicVPNList: rate limited while downloading direct configs; stopping direct downloads.")
                break
            if status in (401, 403):
                print(f"PublicVPNList: direct config download rejected (HTTP {status}); stopping direct downloads.")
                break
            if status != 200 or not raw_blob:
                direct_failures += 1
                continue
            entries = _extract_ovpn_entries_from_bytes(
                raw_blob,
                os.path.basename(urlparse(download_url).path) or "publicvpnlist.ovpn",
            )
            if not entries:
                direct_failures += 1
                continue
            for member_name, member_bytes, ovpn_text in entries:
                _stage_profile(ovpn_text, member_bytes, member_name, explicit_row=rec if len(entries) == 1 else None)

        # 5. Resolve public GitHub ZIP archives referenced by PublicVPNList & cross-match verified rows
        archives_downloaded = 0
        for owner, repo in sorted(github_repos):
            zip_urls = _resolve_github_zip_urls(owner, repo, timeout_sec)
            for zip_url in zip_urls:
                try:
                    status, zip_bytes = _download_bytes_bounded(
                        zip_url,
                        dict(HEADERS),
                        max(timeout_sec, 30.0),
                        max_archive_bytes,
                        f"GitHub archive {owner}/{repo}",
                    )
                except Exception as zip_exc:
                    print(f"PublicVPNList: failed downloading {owner}/{repo} archive: {zip_exc}")
                    break
                if status == 404:
                    continue
                if status != 200 or not zip_bytes:
                    break
                archives_downloaded += 1
                entries = _extract_ovpn_entries_from_bytes(zip_bytes, f"{repo}.zip")
                for member_name, member_bytes, ovpn_text in entries:
                    _stage_profile(ovpn_text, member_bytes, member_name)
                break

        ordered_items = sorted(staged_by_ep.values(), key=lambda pair: pair[0])
        candidates = [cand for _, cand in ordered_items[:max_servers]]
        print(
            f"PublicVPNList: collected {len(candidates)} OpenVPN profiles "
            f"(verified_matched={verified_match_count}, github_archives={archives_downloaded}, "
            f"direct_failed={direct_failures})"
        )
    except Exception as exc:
        print(f"PublicVPNList Error: {exc}")
    return candidates


