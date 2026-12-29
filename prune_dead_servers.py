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
import math
import os
import shutil
import sys
import tempfile
import time

import fetch_servers

PRUNE_MAX_WORKERS = int(os.environ.get("PRUNE_MAX_WORKERS", "30"))
MIN_SERVERS_THRESHOLD = int(os.environ.get("MIN_SERVERS_THRESHOLD", str(fetch_servers.MIN_SERVERS_THRESHOLD)))
MIN_PRUNE_RETENTION_RATIO = float(os.environ.get("MIN_PRUNE_RETENTION_RATIO", "0.50"))


def _write_github_output(pairs: dict[str, str]) -> None:
    output_file = os.environ.get("GITHUB_OUTPUT", "")
    if not output_file:
        return
    with open(output_file, "a", encoding="utf-8") as f:
        for key, value in pairs.items():
            f.write(f"{key}={value}\n")


def _probe_published_server(server: dict, now_unix: int) -> tuple[str, bool, dict | None, str]:
    sid = str(server.get("id") or "")
    ip = str(server.get("ip") or "")
    port = int(server.get("port") or 0)
    proto = str(server.get("protocol") or "udp").lower()
    cert_expiry = server.get("cert_not_after_unix")
    if isinstance(cert_expiry, (int, float)) and cert_expiry <= now_unix:
        return sid, False, None, "expired_cert"

    client_ping = server.get("client_ping") or {}
    has_tls_key = bool(client_ping.get("has_tls_key", False))
    quality = fetch_servers.measure_endpoint_quality(ip, port, proto, has_tls_key=has_tls_key)
    ping_ms = quality.get("ping_ms")
    if not quality.get("alive") or ping_ms is None:
        return sid, False, None, "unreachable"
    if ping_ms > fetch_servers.MAX_PING_MS:
        return sid, False, quality, "high_ping"
    return sid, True, quality, "ok"


def record_pruned_downtime(history_data: dict, removed_ids: list[str], now_unix: int) -> dict:
    """Record mid-interval downtime ('0') in history.json for pruned servers while preserving geo_cache."""
    base = dict(history_data) if isinstance(history_data, dict) else {}
    window = max(1, int(base.get("max_window") or fetch_servers.HISTORY_MAX_RUNS))
    last_updated = int(base.get("last_updated_unix", 0) or 0)
    servers_map = dict(base.get("servers", {})) if isinstance(base.get("servers"), dict) else {}

    for sid in removed_ids:
        if not sid:
            continue
        entry = dict(servers_map.get(sid, {})) if isinstance(servers_map.get(sid), dict) else {}
        old_hist = "".join(ch for ch in str(entry.get("h", "")) if ch in {"0", "1"})
        last_down = int(entry.get("last_down_unix", 0) or 0)
        already_marked = last_updated > 0 and last_down > last_updated and old_hist.endswith("0")
        new_hist = old_hist[-window:] if already_marked else (old_hist + "0")[-window:]
        if "1" in new_hist:
            entry["h"] = new_hist
            entry["last_seen_unix"] = int(entry.get("last_seen_unix", 0) or 0)
            entry["last_down_unix"] = now_unix
            servers_map[sid] = entry
        elif sid in servers_map:
            del servers_map[sid]

    base["max_window"] = window
    base["servers"] = servers_map
    return base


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
            sid, ok, quality, reason = fut.result()
            results[sid] = (ok, quality, reason)

    kept_meta = []
    kept_full = []
    removed_ids = []
    removed_config_paths = []
    for srv in meta_servers:
        sid = str(srv.get("id") or "")
        ok, quality, _ = results.get(sid, (False, None, "missing"))
        if not ok:
            removed_ids.append(sid)
            raw_cp = str(srv.get("config_path") or "")
            if fetch_servers.CONFIG_PATH_RE.match(raw_cp):
                removed_config_paths.append(raw_cp)
            continue
        orig_full = full_by_id.get(sid)
        if orig_full is None:
            raise ValueError(f"Manifest parity mismatch: live server {sid!r} missing from servers.json")

        updated_meta = dict(srv)
        if quality is not None:
            if quality.get("ping_ms") is not None:
                updated_meta["ping_ms"] = quality["ping_ms"]
            if quality.get("jitter_ms") is not None:
                updated_meta["jitter_ms"] = quality["jitter_ms"]
            if quality.get("packet_loss_percent") is not None:
                updated_meta["packet_loss_percent"] = quality["packet_loss_percent"]
        updated_meta["last_verified_unix"] = now
        updated_meta["score"] = fetch_servers.compute_server_score(updated_meta)
        kept_meta.append(updated_meta)

        updated_full = dict(orig_full)
        updated_full["ping_ms"] = updated_meta["ping_ms"]
        if "jitter_ms" in updated_meta:
            updated_full["jitter_ms"] = updated_meta["jitter_ms"]
        if "packet_loss_percent" in updated_meta:
            updated_full["packet_loss_percent"] = updated_meta["packet_loss_percent"]
        updated_full["last_verified_unix"] = now
        updated_full["score"] = updated_meta["score"]
        kept_full.append(updated_full)

    if not removed_ids:
        return {
            "total_before": len(meta_servers),
            "removed_count": 0,
            "remaining_count": len(kept_meta),
            "needs_publish": False,
            "needs_full_refresh": False,
            "removed_ids": [],
            "removed_config_paths": [],
        }

    min_prune_required = MIN_SERVERS_THRESHOLD
    if len(meta_servers) >= max(10, MIN_SERVERS_THRESHOLD * 2) and MIN_PRUNE_RETENTION_RATIO > 0:
        min_prune_required = max(
            MIN_SERVERS_THRESHOLD,
            int(math.ceil(len(meta_servers) * MIN_PRUNE_RETENTION_RATIO)),
        )

    if len(kept_meta) < min_prune_required:
        return {
            "total_before": len(meta_servers),
            "removed_count": len(removed_ids),
            "remaining_count": len(kept_meta),
            "min_required": min_prune_required,
            "needs_publish": False,
            "needs_full_refresh": True,
            "removed_ids": removed_ids,
            "removed_config_paths": removed_config_paths,
        }

    sort_key = lambda x: (
        not x.get("e2e_verified", False),
        -x.get("score", 0),
        x.get("ping_ms", 999999),
        x.get("id", ""),
    )
    kept_meta.sort(key=sort_key)
    kept_full.sort(key=sort_key)
    kept_full_by_id = {s.get("id"): s for s in kept_full}

    input_configs_root = os.path.abspath(os.path.join(input_dir, "configs"))
    parent_dir = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".onevpn-prune-", dir=parent_dir)
    backup_dir = None
    try:
        configs_out = os.path.abspath(os.path.join(staging_dir, "configs"))
        os.makedirs(configs_out, exist_ok=True)
        for srv in kept_meta:
            cp = str(srv.get("config_path") or "")
            if not fetch_servers.CONFIG_PATH_RE.match(cp):
                raise ValueError(f"Invalid config_path in snapshot: {cp!r}")
            src_cfg = os.path.abspath(os.path.join(input_dir, cp))
            dst_cfg = os.path.abspath(os.path.join(staging_dir, cp))
            if not src_cfg.startswith(input_configs_root + os.sep) or os.path.islink(src_cfg):
                raise ValueError(f"Unsafe or symlinked source config_path: {cp!r}")
            if not dst_cfg.startswith(configs_out + os.sep):
                raise ValueError(f"Unsafe destination config_path: {cp!r}")
            if not os.path.isfile(src_cfg):
                raise FileNotFoundError(f"Missing config file for live server: {cp}")
            with open(src_cfg, "rb") as cf:
                cfg_bytes = cf.read()
            actual_sha = fetch_servers.hashlib.sha256(cfg_bytes).hexdigest()
            expected_sha = str(srv.get("config_sha256") or "").strip().lower()
            if expected_sha and expected_sha != actual_sha:
                raise ValueError(f"SHA-256 mismatch for {cp}: expected {expected_sha!r}, got {actual_sha!r}")
            if not expected_sha:
                srv["config_sha256"] = actual_sha
                matching_full = kept_full_by_id.get(srv.get("id"))
                if matching_full is not None:
                    matching_full["config_sha256"] = actual_sha
            os.makedirs(os.path.dirname(dst_cfg), exist_ok=True)
            shutil.copy2(src_cfg, dst_cfg)

        new_meta = dict(meta_payload)
        new_meta["last_pruned_unix"] = now
        new_meta["total_servers"] = len(kept_meta)
        new_meta["servers"] = kept_meta

        new_full = dict(full_payload)
        new_full["last_pruned_unix"] = now
        new_full["total_servers"] = len(kept_full)
        new_full["servers"] = kept_full

        with open(os.path.join(staging_dir, "servers_meta.json"), "w", encoding="utf-8") as f:
            json.dump(new_meta, f, separators=(",", ":"), ensure_ascii=False)
        with open(os.path.join(staging_dir, "servers.json"), "w", encoding="utf-8") as f:
            json.dump(new_full, f, separators=(",", ":"), ensure_ascii=False)
        if os.path.isfile(history_path):
            try:
                with open(history_path, encoding="utf-8") as hf:
                    raw_hist = json.load(hf)
                updated_hist = record_pruned_downtime(raw_hist, removed_ids, now)
                with open(os.path.join(staging_dir, "history.json"), "w", encoding="utf-8") as hf:
                    json.dump(updated_hist, hf, separators=(",", ":"), ensure_ascii=False)
            except Exception:
                shutil.copy2(history_path, os.path.join(staging_dir, "history.json"))

        fetch_servers.validate_output_bundle(
            staging_dir,
            min_servers=MIN_SERVERS_THRESHOLD,
            require_sha256=True,
        )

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
        "removed_config_paths": removed_config_paths,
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
        min_req = summary.get("min_required", MIN_SERVERS_THRESHOLD)
        msg = (
            f"Prune safety guard: {summary['removed_count']}/{summary['total_before']} servers down; "
            f"only {summary['remaining_count']} left (min {min_req}). "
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
