"""Approved first-party VPN provider collectors (VPNGate CSV and RiseupVPN LEAP v3)."""

import base64
import csv
from io import StringIO
import ipaddress
import re
from urllib.parse import urlparse
import requests

from .config import HEADERS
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
