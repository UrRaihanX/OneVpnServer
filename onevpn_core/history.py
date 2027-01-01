"""Rolling uptime history, snapshot baseline loading, fleet-drop safety guards, and server scoring."""

from collections import Counter
import json
import math
import os
import time

from .config import (
    ALLOW_LARGE_SERVER_DROP,
    DROP_GUARD_MAX_STALE_SECONDS,
    HISTORY_MAX_RUNS,
    MAX_PING_MS,
    MIN_HISTORY_SAMPLE_INTERVAL_SECONDS,
    MIN_SERVER_RETENTION_RATIO,
    MIN_SERVERS_THRESHOLD,
    PROVIDER_WIPEOUT_MIN_PREV,
)


def load_uptime_history(path: str) -> dict:
    """Load rolling uptime history and GeoIP cache from previous run; return empty state if missing/invalid."""
    empty = {"max_window": HISTORY_MAX_RUNS, "last_updated_unix": 0, "servers": {}, "geo_cache": {}}
    if not path or not os.path.isfile(path):
        return empty
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        servers = data.get("servers", {})
        if not isinstance(servers, dict):
            return empty
        cleaned = {}
        for sid, entry in servers.items():
            if not isinstance(sid, str) or not isinstance(entry, dict):
                continue
            hist = "".join(ch for ch in str(entry.get("h", "")) if ch in {"0", "1"})[-HISTORY_MAX_RUNS:]
            if hist:
                item_state = {
                    "h": hist,
                    "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
                }
                last_down = int(entry.get("last_down_unix", 0) or 0)
                if last_down > 0:
                    item_state["last_down_unix"] = last_down
                cleaned[sid] = item_state
        raw_geo_cache = data.get("geo_cache", {})
        return {
            "max_window": HISTORY_MAX_RUNS,
            "last_updated_unix": int(data.get("last_updated_unix", 0) or 0),
            "servers": cleaned,
            "geo_cache": raw_geo_cache if isinstance(raw_geo_cache, dict) else {},
        }
    except Exception:
        return empty


def load_previous_snapshot_meta(path: str) -> dict:
    """Load previous published servers_meta.json snapshot for fleet-drop comparison."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("servers"), list):
            return {}
        return data
    except Exception:
        return {}


def _infer_source_from_id(server_id: str) -> str:
    sid = str(server_id or "").strip().lower()
    if sid.startswith("riseup_"):
        return "riseup"
    if sid.startswith("coopvpn_"):
        return "coopvpn"
    if sid.startswith("autoovpn_"):
        return "autoovpn"
    if sid.startswith("vpnbook_"):
        return "vpnbook"
    if sid.startswith("vpngateserver_"):
        return "vpngateserver"
    return "vpngate"


def check_fleet_drop_safety(
    publishable_servers: list,
    prev_meta: dict | None = None,
    prev_history: dict | None = None,
    now_unix: int | None = None,
) -> tuple[bool, str]:
    """Fail-closed fleet guard enforcing MIN_SERVERS_THRESHOLD, relative retention ratio, and active-provider wipeout check."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    current_count = len(publishable_servers)
    if current_count < MIN_SERVERS_THRESHOLD:
        return (
            False,
            f"Safety guard triggered: only {current_count} publishable live servers found "
            f"(minimum required: {MIN_SERVERS_THRESHOLD}). Skipping output generation to keep existing data.",
        )

    allow_override = ALLOW_LARGE_SERVER_DROP or (
        os.environ.get("ALLOW_LARGE_SERVER_DROP", "").strip().lower() in {"1", "true", "yes"}
    )
    if allow_override:
        return True, ""

    prev_total = 0
    prev_updated_unix = 0
    prev_by_source: Counter = Counter()

    if isinstance(prev_meta, dict) and isinstance(prev_meta.get("servers"), list) and prev_meta["servers"]:
        prev_servers_list = [s for s in prev_meta["servers"] if isinstance(s, dict)]
        prev_total = len(prev_servers_list)
        prev_updated_unix = int(prev_meta.get("last_updated_unix", 0) or 0)
        for srv in prev_servers_list:
            src = str(srv.get("source") or _infer_source_from_id(srv.get("id", ""))).strip().lower()
            if src:
                prev_by_source[src] += 1
    elif isinstance(prev_history, dict) and isinstance(prev_history.get("servers"), dict):
        prev_updated_unix = int(prev_history.get("last_updated_unix", 0) or 0)
        for sid, entry in prev_history["servers"].items():
            if isinstance(entry, dict) and str(entry.get("h", "")).endswith("1"):
                prev_total += 1
                prev_by_source[_infer_source_from_id(sid)] += 1

    if prev_total <= 0:
        return True, ""

    if prev_updated_unix > 0 and (now - prev_updated_unix) > DROP_GUARD_MAX_STALE_SECONDS:
        return True, ""

    min_baseline_for_ratio = max(10, MIN_SERVERS_THRESHOLD * 2)
    if prev_total >= min_baseline_for_ratio and MIN_SERVER_RETENTION_RATIO > 0:
        min_expected = max(MIN_SERVERS_THRESHOLD, int(math.ceil(prev_total * MIN_SERVER_RETENTION_RATIO)))
        if current_count < min_expected:
            return (
                False,
                f"Safety guard triggered: sudden fleet drop from {prev_total} to {current_count} servers "
                f"(minimum required retention: {min_expected} at ratio {MIN_SERVER_RETENTION_RATIO:.2f}). "
                "Skipping output generation to keep existing data.",
            )

    curr_by_source = Counter(str(s.get("source", "")).strip().lower() for s in publishable_servers)
    for approved_src in ("vpngate", "riseup"):
        prev_src_count = prev_by_source.get(approved_src, 0)
        if prev_src_count >= PROVIDER_WIPEOUT_MIN_PREV and curr_by_source.get(approved_src, 0) == 0:
            return (
                False,
                f"Safety guard triggered: previously active source '{approved_src}' dropped from "
                f"{prev_src_count} to 0 live servers. Skipping output generation to keep existing data.",
            )

    return True, ""


def compute_server_score(server: dict) -> int:
    """Compute a 0-100 quality score balancing rolling uptime (30), runner RTT (25), E2E verification (15), stability (15), and throughput (15)."""
    ping_ms = server.get("ping_ms")
    if isinstance(ping_ms, (int, float)) and ping_ms > 0:
        if ping_ms <= 50:
            ping_pts = 25.0
        elif ping_ms >= MAX_PING_MS:
            ping_pts = 0.0
        else:
            span = max(1.0, float(MAX_PING_MS - 50))
            ping_pts = 25.0 * (1.0 - (float(ping_ms) - 50.0) / span)
    else:
        ping_pts = 0.0

    loss_pct = float(server.get("packet_loss_percent", 0.0) or 0.0)
    jitter_ms = float(server.get("jitter_ms", 0.0) or 0.0)
    loss_penalty = min(12.0, max(0.0, loss_pct) * 0.25)
    jitter_penalty = min(6.0, max(0.0, jitter_ms - 10.0) * 0.1)
    stability_pts = max(0.0, 15.0 - loss_penalty - jitter_penalty)

    uptime_pct = float(server.get("uptime_percent", 0.0) or 0.0)
    uptime_checks = int(server.get("uptime_checks", 0) or 0)
    if uptime_checks <= 0:
        uptime_pts = 18.0
    elif uptime_checks < 5:
        weight = uptime_checks / 5.0
        uptime_pts = 18.0 * (1.0 - weight) + (uptime_pct / 100.0 * 30.0) * weight
    else:
        uptime_pts = (uptime_pct / 100.0) * 30.0

    if server.get("e2e_verified"):
        handshake_ms = server.get("e2e_handshake_ms")
        if isinstance(handshake_ms, (int, float)) and handshake_ms > 0:
            if handshake_ms <= 2000:
                handshake_bonus = 5.0
            elif handshake_ms >= 12000:
                handshake_bonus = 0.0
            else:
                handshake_bonus = 5.0 * (1.0 - (float(handshake_ms) - 2000.0) / 10000.0)
        else:
            handshake_bonus = 4.0
        e2e_pts = 10.0 + handshake_bonus
    else:
        e2e_pts = 0.0

    measured_down = float(server.get("download_mbps") or 0.0)
    effective_speed = measured_down if measured_down > 0 else float(server.get("speed_mbps", 0.0) or 0.0)
    if effective_speed > 0:
        speed_pts = min(15.0, (effective_speed / 50.0) * 15.0)
    else:
        speed_pts = 9.0

    return max(0, min(100, int(round(ping_pts + stability_pts + uptime_pts + e2e_pts + speed_pts))))


def apply_history_and_scores(
    servers: list,
    prev_history: dict,
    now_unix: int | None = None,
    geo_cache: dict | None = None,
    untested_ids: set | None = None,
) -> dict:
    """Update rolling uptime history (preserving budget-skipped untested servers) and attach uptime & score fields."""
    ts = int(time.time()) if now_unix is None else int(now_unix)
    window = max(1, int(HISTORY_MAX_RUNS))
    prev_dict = prev_history if isinstance(prev_history, dict) else {}
    prev_servers = prev_dict.get("servers", {}) if isinstance(prev_dict.get("servers"), dict) else {}
    prev_updated = int(prev_dict.get("last_updated_unix", 0) or 0)
    is_rapid_rerun = prev_updated > 0 and 0 <= (ts - prev_updated) < MIN_HISTORY_SAMPLE_INTERVAL_SECONDS
    skipped_untested = set(untested_ids) if untested_ids else set()

    live_ids = {s["id"] for s in servers}
    next_servers = {}

    for server in servers:
        sid = server["id"]
        prev_entry = prev_servers.get(sid, {}) if isinstance(prev_servers.get(sid), dict) else {}
        old_hist = str(prev_entry.get("h", ""))
        prev_down = int(prev_entry.get("last_down_unix", 0) or 0)
        pruned_after_last_full = prev_updated > 0 and prev_down > prev_updated and old_hist.endswith("0")
        if is_rapid_rerun and old_hist and not pruned_after_last_full:
            new_hist = (old_hist[:-1] + "1")[-window:]
        else:
            new_hist = (old_hist + "1")[-window:]
        checks = len(new_hist)
        up = new_hist.count("1")
        server["uptime_percent"] = round((up / checks) * 100.0, 1) if checks else 100.0
        server["uptime_checks"] = checks
        server["score"] = compute_server_score(server)
        next_entry = {"h": new_hist, "last_seen_unix": ts}
        if prev_down > 0:
            next_entry["last_down_unix"] = prev_down
        next_servers[sid] = next_entry

    for sid, entry in prev_servers.items():
        if sid in live_ids or not isinstance(entry, dict):
            continue
        old_hist = str(entry.get("h", ""))
        last_down = int(entry.get("last_down_unix", 0) or 0)
        if sid in skipped_untested:
            preserved_hist = old_hist[-window:]
            if "1" in preserved_hist:
                next_entry = {
                    "h": preserved_hist,
                    "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
                }
                if last_down > 0:
                    next_entry["last_down_unix"] = last_down
                next_servers[sid] = next_entry
            continue

        already_recorded_by_prune = prev_updated > 0 and last_down > prev_updated and old_hist.endswith("0")
        if already_recorded_by_prune:
            new_hist = old_hist[-window:]
        elif is_rapid_rerun and old_hist:
            new_hist = (old_hist[:-1] + "0")[-window:]
            last_down = ts
        else:
            new_hist = (old_hist + "0")[-window:]
            last_down = ts
        if "1" in new_hist:
            next_entry = {
                "h": new_hist,
                "last_seen_unix": int(entry.get("last_seen_unix", 0) or 0),
            }
            if last_down > 0:
                next_entry["last_down_unix"] = last_down
            next_servers[sid] = next_entry

    active_geo_cache = geo_cache if isinstance(geo_cache, dict) else prev_dict.get("geo_cache", {})
    result = {
        "max_window": window,
        "last_updated_unix": prev_updated if is_rapid_rerun else ts,
        "servers": next_servers,
    }
    if isinstance(active_geo_cache, dict) and active_geo_cache:
        result["geo_cache"] = active_geo_cache
    return result
