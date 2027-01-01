"""Isolated policy-routed OpenVPN end-to-end tunnel verification, leak checks, and speedtests."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import os
import queue
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from .config import (
    E2E_HANDSHAKE_TIMEOUT_SECONDS,
    E2E_MAX_TESTS_PER_GROUP,
    E2E_MAX_WORKERS,
    E2E_REQUIRE_VERIFIED,
    E2E_SHARED_INFRA_MAX_ATTEMPTS,
    E2E_SHARED_INFRA_TARGET_PASSES,
    E2E_SPEEDTEST_DOWN_BYTES,
    E2E_SPEEDTEST_ENABLED,
    E2E_SPEEDTEST_HOST,
    E2E_SPEEDTEST_TIMEOUT_SECONDS,
    E2E_SPEEDTEST_UP_BYTES,
    E2E_TIME_BUDGET_SECONDS,
    SHARED_INFRA_SOURCES,
    _E2E_THREAD_LOCAL,
)
from .net import is_public_ipv4
from .ovpn import inspect_profile_leak_protection, make_safe_test_profile

CONTROL_TLS_RE = re.compile(
    r"Control Channel:\s*(TLSv1\.[0-9]),\s*cipher\s+(?:TLSv1\.[0-9]\s+|TLSv1/SSLv3\s+)?([A-Za-z0-9_+-]+)",
    re.IGNORECASE,
)
DATA_CIPHER_RE = re.compile(
    r"(?:Outgoing\s+)?Data Channel:\s*Cipher\s+'([A-Za-z0-9-]+)'",
    re.IGNORECASE,
)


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


def _has_fatal_openvpn_error(log_text: str) -> bool:
    """Detect fatal OpenVPN handshake/config errors while ignoring non-fatal [PUSH-OPTIONS] warnings."""
    if not log_text:
        return False
    fatal_markers = (
        "AUTH_FAILED",
        "Exiting due to fatal error",
        "VERIFY ERROR",
        "TLS Error",
        "Connection refused",
    )
    if any(marker in log_text for marker in fatal_markers):
        return True
    for line in log_text.splitlines():
        if "Options error" in line and "[PUSH-OPTIONS]" not in line:
            return True
    return False


def has_public_ipv6_in_addr_output(stdout: str) -> bool:
    """Return True only if ip -6 addr output contains a publicly routable global IPv6 address."""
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
    cmd_timeout = timeout_sec + 2
    sub_timeout = cmd_timeout + 6
    base_cmd = (
        ["sudo", "timeout", "-k", "3", str(cmd_timeout), "curl", "-4", "--interface", tun_device]
        if isolated_tun
        else ["timeout", "-k", "3", str(cmd_timeout), "curl", "-4"]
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
                    if _has_fatal_openvpn_error(log_text):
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
                ["sudo", "timeout", "-k", "3", "14", "curl", "-4", "--interface", tun_device]
                if isolated_tun
                else ["timeout", "-k", "3", "14", "curl", "-4"]
            ) + [
                "--resolve", f"api.ipify.org:443:{route_ip}",
                "--noproxy", "*", "--fail", "--silent", "--show-error",
                "--connect-timeout", "8", "--max-time", "12",
                "https://api.ipify.org",
            ]
            egress_start = time.monotonic()
            egress = subprocess.run(
                curl_cmd,
                capture_output=True, text=True, timeout=20, env=safe_env,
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
                pids_to_kill = []
                if os.path.exists(pid_path):
                    with open(pid_path, "r", encoding="utf-8") as handle:
                        openvpn_pid = handle.read().strip()
                    if openvpn_pid.isdigit():
                        pids_to_kill.append(openvpn_pid)
                if process and process.poll() is None:
                    proc_pid = str(process.pid)
                    if proc_pid not in pids_to_kill:
                        pids_to_kill.append(proc_pid)
                if pids_to_kill:
                    subprocess.run(
                        ["sudo", "kill", "-TERM", *pids_to_kill],
                        capture_output=True, timeout=5,
                    )
                    if process and process.poll() is None:
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            subprocess.run(
                                ["sudo", "kill", "-KILL", *pids_to_kill],
                                capture_output=True, timeout=5,
                            )
                            try:
                                process.wait(timeout=5)
                            except Exception:
                                pass
            except Exception:
                if process and process.poll() is None:
                    try:
                        subprocess.run(
                            ["sudo", "kill", "-KILL", str(process.pid)],
                            capture_output=True, timeout=5,
                        )
                    except Exception:
                        pass
                    try:
                        process.wait(timeout=2)
                    except Exception:
                        pass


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

    interleaved = []
    max_len = max((len(q) for q in group_queues.values()), default=0)
    for pos in range(max_len):
        for key in sorted(group_queues.keys()):
            q = group_queues[key]
            if pos < len(q):
                interleaved.append((key, q[pos]))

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

    expected = {
        "vpngate": "VPNGate",
        "riseup": "RiseupVPN",
        "coopvpn": "CoopVPN",
        "autoovpn": "AutoOVPN",
        "vpnbook": "VPNBook",
        "vpngateserver": "VPNGateServer",
    }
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
