"""Approved VPN provider collectors (VPNGate CSV, RiseupVPN LEAP v3, and PublicVPNList API v1)."""

import base64
from collections import Counter
import csv
from io import StringIO
import ipaddress
import os
import re
import time
from urllib.parse import urlparse
import requests

from .config import (
    HEADERS,
    MAX_OVPN_BYTES,
    PUBLICVPNLIST_API_BASE,
    PUBLICVPNLIST_MAX_PAGES,
    PUBLICVPNLIST_MAX_SERVERS,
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


def _looks_like_ovpn_config(text: str) -> bool:
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    if not stripped:
        return False
    if len(stripped.encode("utf-8", errors="ignore")) > MAX_OVPN_BYTES:
        return False
    prefix = stripped[:256].lower()
    if prefix.startswith("<!doctype") or prefix.startswith("<html") or prefix.startswith("<?xml"):
        return False
    if not REMOTE_RE.search(stripped):
        return False
    return bool(re.search(r"(?im)^\s*(?:client|dev\s+tun|<ca>)\b", stripped))


def _parse_retry_after_seconds(resp) -> float:
    raw = ""
    headers = getattr(resp, "headers", None)
    if headers:
        raw = str(headers.get("Retry-After") or headers.get("retry-after") or "").strip()
    try:
        return max(1.0, min(float(raw), 10.0))
    except (TypeError, ValueError):
        return 3.0


def fetch_publicvpnlist():
    """Fetch checked OpenVPN server profiles from PublicVPNList API v1 using a Bearer API key."""
    candidates = []
    api_key = os.environ.get("PUBLICVPNLIST_API_KEY", "").strip()
    if not api_key:
        print("PublicVPNList: PUBLICVPNLIST_API_KEY not set; skipping.")
        return candidates

    api_base = str(os.environ.get("PUBLICVPNLIST_API_BASE", PUBLICVPNLIST_API_BASE) or "").strip().rstrip("/")
    max_pages = max(1, int(os.environ.get("PUBLICVPNLIST_MAX_PAGES", str(PUBLICVPNLIST_MAX_PAGES))))
    max_servers = max(1, int(os.environ.get("PUBLICVPNLIST_MAX_SERVERS", str(PUBLICVPNLIST_MAX_SERVERS))))
    timeout_sec = max(5.0, float(os.environ.get("PUBLICVPNLIST_TIMEOUT_SECONDS", str(PUBLICVPNLIST_TIMEOUT_SECONDS))))

    try:
        _validate_leap_https_url(api_base, "PublicVPNList API base")
        auth_headers = {
            **HEADERS,
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        all_records = []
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

        source_breakdown = Counter(
            str(rec.get("source_name") or "unknown").strip() or "unknown"
            for rec in all_records
        )
        downloadable = []
        seen_endpoints = set()
        for rec in all_records:
            download_url = str(rec.get("config_download_url") or "").strip()
            if not download_url:
                continue
            endpoint_key = (
                str(rec.get("ip") or rec.get("hostname") or "").strip().lower(),
                rec.get("port"),
                str(rec.get("transport") or "").strip().lower(),
            )
            if endpoint_key[0] and endpoint_key in seen_endpoints:
                continue
            if endpoint_key[0]:
                seen_endpoints.add(endpoint_key)
            downloadable.append((rec, download_url))

        print(
            f"PublicVPNList: fetched {len(all_records)} online OpenVPN metadata records "
            f"({len(downloadable)} with config_download_url, sources={dict(source_breakdown.most_common(5))})"
        )
        if all_records and not downloadable:
            print(
                "PublicVPNList: no OpenVPN records expose a direct config_download_url "
                "(OpenVPN configs may require the website's protected single-use download flow)."
            )
            return candidates

        download_failures = 0
        for rec, download_url in downloadable[:max_servers]:
            try:
                _validate_leap_https_url(download_url, "PublicVPNList config_download_url")
            except ValueError:
                continue

            req_headers = dict(HEADERS)
            if _is_publicvpnlist_host(download_url):
                req_headers["Authorization"] = f"Bearer {api_key}"

            try:
                cfg_resp = requests.get(
                    download_url,
                    headers=req_headers,
                    timeout=(8, timeout_sec),
                    verify=True,
                )
            except Exception:
                download_failures += 1
                continue

            if cfg_resp.status_code == 429:
                print("PublicVPNList: rate limited while downloading configs; stopping early.")
                break
            if cfg_resp.status_code in (401, 403):
                print(f"PublicVPNList: config download rejected (HTTP {cfg_resp.status_code}); stopping.")
                break
            if cfg_resp.status_code != 200:
                download_failures += 1
                continue
            try:
                _assert_safe_leap_response(cfg_resp, "PublicVPNList config_download_url")
            except ValueError:
                download_failures += 1
                continue

            ovpn_text = cfg_resp.text
            if not _looks_like_ovpn_config(ovpn_text):
                download_failures += 1
                continue

            raw_speed = rec.get("checker_measured_throughput_mbps")
            if raw_speed is None:
                raw_speed = rec.get("speed_mbps")
            try:
                speed_mbps = round(float(raw_speed or 0.0), 2)
                if speed_mbps < 0:
                    speed_mbps = 0.0
            except (TypeError, ValueError):
                speed_mbps = 0.0

            requires_auth = bool(re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text))
            upstream_name = str(rec.get("source_name") or "").lower()
            username = "vpn" if (requires_auth and "vpngate" in upstream_name) else ""
            password = "vpn" if (requires_auth and "vpngate" in upstream_name) else ""

            candidates.append({
                "speed_mbps": speed_mbps,
                "ovpn_text": ovpn_text,
                "country": str(rec.get("country_name") or "Unknown").strip() or "Unknown",
                "country_code": normalize_country_code(rec.get("country_code")),
                "source": "publicvpnlist",
                "username": username,
                "password": password,
                "requires_auth": requires_auth,
                "publishable": True,
            })

        print(
            f"PublicVPNList: collected {len(candidates)} OpenVPN profiles "
            f"(attempted {min(len(downloadable), max_servers)}, skipped/failed {download_failures})"
        )
    except Exception as exc:
        print(f"PublicVPNList Error: {exc}")
    return candidates

