"""OpenVPN profile allowlist sanitization, leak-protection inspection, and X.509 cert expiry extraction."""

from datetime import timezone
import re
from cryptography import x509

from .config import FILTERING_DNS_SERVERS
from .net import is_public_ipv4, is_routable_ipv4, is_valid_ipv4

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

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.S,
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

    if pinned_ip and pinned_port and not remote_emitted:
        if not is_routable_ipv4(pinned_ip) or (reject_non_public_ip and not is_public_ipv4(pinned_ip)):
            return None, "remote endpoint is not a public IPv4 address"
        if pinned_proto in {"tcp", "udp"}:
            output.append(f"remote {pinned_ip} {pinned_port} {pinned_proto}")
        else:
            output.append(f"remote {pinned_ip} {pinned_port}")

    return "\n".join(output) + "\n", None


def patch_ovpn_config(ovpn_text: str, requires_auth: bool) -> str:
    """Normalize third-party profiles with a strict directive allowlist."""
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
