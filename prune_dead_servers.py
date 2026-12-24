"""Fast health-check and auto-prune for currently published OneVPN servers.

Reads the live data-branch snapshot, probes every published server in parallel
(TCP + UDP OpenVPN control-channel check + cert expiry check), and removes
dead/unreachable servers immediately without waiting for the full 30-min scrape.

Exit codes:
  0 - Healthy or pruned cleanly (check GITHUB_OUTPUT for needs_publish=true|false)
  2 - Remaining live servers dropped below MIN_SERVERS_THRESHOLD (keeps old data;
      caller should trigger a full update.yml refresh and alert Telegram)
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import sys
import tempfile
import time

import fetch_servers

PRUNE_MAX_WORKERS = int(os.environ.get("PRUNE_MAX_WORKERS", "30"))
MIN_SERVERS_THRESHOLD = int(os.environ.get("MIN_SERVERS_THRESHOLD", str(fetch_servers.MIN_SERVERS_THRESHOLD)))


def _write_github_output(pairs: dict[str, str]) -> None:
    output_file = os.environ.get("GITHUB_OUTPUT", "")
    if not output_file:
        return
    with open(output_file, "a", encoding="utf-8") as f:
        for key, value in pairs.items():
            f.write(f"{key}={value}\n")


def _probe_published_server(server: dict, now_unix: int) -> tuple[str, bool, int | None, str]:
    sid = str(server.get("id") or "")
    ip = str(server.get("ip") or "")
    port = int(server.get("port") or 0)
    proto = str(server.get("protocol") or "udp").lower()
    cert_expiry = server.get("cert_not_after_unix")
    if isinstance(cert_expiry, (int, float)) and cert_expiry <= now_unix:
        return sid, False, None, "expired_cert"

    client_ping = server.get("client_ping") or {}
    has_tls_key = bool(client_ping.get("has_tls_key", False))
    alive, ping_ms = fetch_servers.check_server_health(ip, port, proto, has_tls_key=has_tls_key)
    if not alive or ping_ms is None:
        return sid, False, None, "unreachable"
    if ping_ms > fetch_servers.MAX_PING_MS:
        return sid, False, ping_ms, "high_ping"
    return sid, True, ping_ms, "ok"


def prune_snapshot(input_dir: str, output_dir: str, now_unix: int | None = None) -> dict:
    """Probe published servers in input_dir and write pruned bundle to output_dir if needed."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    meta_path = os.path.join(input_dir, "servers_meta.json")
    full_path = os.path.join(input_dir, "servers.json")
    history_path = os.path.join(input_dir, "history.json")

    with open(meta_path, encoding="utf-8") as f:
        meta_payload = json.load(f)
    with open(full_path, encoding="utf-8") as f:
        full_payload = json.load(f)

    meta_servers = meta_payload.get("servers", [])
    full_by_id = {s.get("id"): s for s in full_payload.get("servers", []) if isinstance(s, dict)}
    if not meta_servers:
        return {
            "total_before": 0,
            "removed_count": 0,
            "remaining_count": 0,
            "needs_publish": False,
            "needs_full_refresh": True,
            "removed_ids": [],
        }

    results = {}
    with ThreadPoolExecutor(max_workers=PRUNE_MAX_WORKERS) as executor:
        futures = [executor.submit(_probe_published_server, srv, now) for srv in meta_servers]
        for fut in futures:
            sid, ok, ping_ms, reason = fut.result()
            results[sid] = (ok, ping_ms, reason)

    kept_meta = []
    kept_full = []
    removed_ids = []
    for srv in meta_servers:
        sid = str(srv.get("id") or "")
        ok, ping_ms, _ = results.get(sid, (False, None, "missing"))
        if not ok:
            removed_ids.append(sid)
            continue
        updated_meta = dict(srv)
        if ping_ms is not None:
            updated_meta["ping_ms"] = ping_ms
        updated_meta["last_verified_unix"] = now
        kept_meta.append(updated_meta)

        orig_full = full_by_id.get(sid)
        if orig_full is not None:
            updated_full = dict(orig_full)
            updated_full["ping_ms"] = updated_meta["ping_ms"]
            updated_full["last_verified_unix"] = now
            kept_full.append(updated_full)

    if not removed_ids:
        return {
            "total_before": len(meta_servers),
            "removed_count": 0,
            "remaining_count": len(kept_meta),
            "needs_publish": False,
            "needs_full_refresh": False,
            "removed_ids": [],
        }

    if len(kept_meta) < MIN_SERVERS_THRESHOLD:
        return {
            "total_before": len(meta_servers),
            "removed_count": len(removed_ids),
            "remaining_count": len(kept_meta),
            "needs_publish": False,
            "needs_full_refresh": True,
            "removed_ids": removed_ids,
        }

    parent_dir = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".onevpn-prune-", dir=parent_dir)
    backup_dir = None
    try:
        configs_out = os.path.join(staging_dir, "configs")
        os.makedirs(configs_out, exist_ok=True)
        for srv in kept_meta:
            cp = str(srv.get("config_path") or "")
            src_cfg = os.path.join(input_dir, cp)
            dst_cfg = os.path.join(staging_dir, cp)
            if not os.path.isfile(src_cfg):
                raise FileNotFoundError(f"Missing config file for live server: {cp}")
            os.makedirs(os.path.dirname(dst_cfg), exist_ok=True)
            shutil.copy2(src_cfg, dst_cfg)

        new_meta = dict(meta_payload)
        new_meta["last_updated_unix"] = now
        new_meta["total_servers"] = len(kept_meta)
        new_meta["servers"] = kept_meta

        new_full = dict(full_payload)
        new_full["last_updated_unix"] = now
        new_full["total_servers"] = len(kept_full)
        new_full["servers"] = kept_full

        with open(os.path.join(staging_dir, "servers_meta.json"), "w", encoding="utf-8") as f:
            json.dump(new_meta, f, separators=(",", ":"), ensure_ascii=False)
        with open(os.path.join(staging_dir, "servers.json"), "w", encoding="utf-8") as f:
            json.dump(new_full, f, separators=(",", ":"), ensure_ascii=False)
        if os.path.isfile(history_path):
            shutil.copy2(history_path, os.path.join(staging_dir, "history.json"))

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

    return {
        "total_before": len(meta_servers),
        "removed_count": len(removed_ids),
        "remaining_count": len(kept_meta),
        "needs_publish": True,
        "needs_full_refresh": False,
        "removed_ids": removed_ids,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) < 2:
        print("Usage: python3 prune_dead_servers.py <input_dir> <output_dir>", file=sys.stderr)
        return 1
    input_dir, output_dir = args[0], args[1]
    summary = prune_snapshot(input_dir, output_dir)

    _write_github_output({
        "needs_publish": "true" if summary["needs_publish"] else "false",
        "needs_full_refresh": "true" if summary["needs_full_refresh"] else "false",
        "removed_count": str(summary["removed_count"]),
        "remaining_count": str(summary["remaining_count"]),
        "total_before": str(summary["total_before"]),
    })

    if summary["needs_full_refresh"]:
        msg = (
            f"Prune safety guard: {summary['removed_count']}/{summary['total_before']} servers down; "
            f"only {summary['remaining_count']} left (min {MIN_SERVERS_THRESHOLD}). "
            "Keeping existing data and requesting full refresh."
        )
        print(msg)
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            print(f"::warning::{msg}")
        return 2

    if summary["needs_publish"]:
        print(
            f"Pruned {summary['removed_count']} dead server(s); "
            f"{summary['remaining_count']}/{summary['total_before']} remain live."
        )
    else:
        print(f"All {summary['remaining_count']} published server(s) are live; no prune needed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
