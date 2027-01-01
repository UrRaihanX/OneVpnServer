"""Candidate deduplication and top-level causally ordered pipeline orchestrator."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import os
import re
import time

from .bundle import write_output_bundle
from .config import HISTORY_INPUT_PATH, MAX_WORKERS, OUTPUT_DIR, PREV_META_PATH
from .e2e import run_end_to_end_checks
from .geoip import enrich_with_geoip
from .history import (
    apply_history_and_scores,
    check_fleet_drop_safety,
    load_previous_snapshot_meta,
    load_uptime_history,
)
from .net import extract_server_endpoint, pin_remote_ip, pre_resolve_candidate_hosts
from .ovpn import extract_ovpn_cert_expiry, patch_ovpn_config
from .probing import filter_max_ping_servers, process_server
from .providers import (
    fetch_autoovpn,
    fetch_coopvpn,
    fetch_riseup,
    fetch_vpnbook,
    fetch_vpngate,
    fetch_vpngateserver,
)


def _candidate_dedup_rank(item: dict, source_priority: dict, now_unix: int) -> tuple:
    ovpn_text = item.get("ovpn_text", "")
    cert_info = extract_ovpn_cert_expiry(ovpn_text)
    expiry = cert_info.get("cert_not_after_unix")
    is_expired = 1 if (expiry is not None and expiry <= now_unix) else 0
    is_tap = 1 if re.search(r"(?im)^\s*(?:--)?dev(?:-type)?\s+tap\b", ovpn_text) else 0
    prio = source_priority.get(str(item.get("source", "")).lower(), 99)
    try:
        speed = float(item.get("speed_mbps", 0.0) or 0.0)
    except (TypeError, ValueError):
        speed = 0.0
    return (is_expired, is_tap, prio, -speed)


def deduplicate_candidates(raw_candidates):
    """Keep one record per endpoint, preferring valid certificates, approved providers, and higher throughput."""
    pre_resolve_candidate_hosts(raw_candidates)
    source_priority = {
        "vpngate": 0,
        "riseup": 1,
        "coopvpn": 2,
        "autoovpn": 3,
        "vpnbook": 4,
        "vpngateserver": 5,
    }
    now_unix = int(time.time())
    unique_map = {}
    rank_map = {}
    for item in raw_candidates:
        ip, port, proto, has_tls_key = extract_server_endpoint(item["ovpn_text"])
        if not ip:
            continue
        key = (ip, port, proto)
        rank = _candidate_dedup_rank(item, source_priority, now_unix)
        old_rank = rank_map.get(key)
        if old_rank is None or rank < old_rank:
            item.update({
                "ip": ip,
                "port": port,
                "protocol": proto,
                "has_tls_key": has_tls_key,
                "ovpn_text": pin_remote_ip(item["ovpn_text"], ip, port),
            })
            unique_map[key] = item
            rank_map[key] = rank
    return unique_map


def main():
    # Step 1: Load prior rolling history and snapshot baseline first so they guide E2E priority & safety guards.
    history_path = HISTORY_INPUT_PATH or os.environ.get("HISTORY_INPUT_PATH", "")
    prev_meta_path = PREV_META_PATH or os.environ.get("PREV_META_PATH", "")
    prev_history = load_uptime_history(history_path)
    prev_meta = load_previous_snapshot_meta(prev_meta_path)

    # Step 2: Scrape approved providers independently.
    raw_candidates = []
    source_fetchers = [
        ("VPNGate", fetch_vpngate),
        ("RiseupVPN", fetch_riseup),
        ("CoopVPN", fetch_coopvpn),
        ("AutoOVPN", fetch_autoovpn),
        ("VPNBook", fetch_vpnbook),
        ("VPNGateServer", fetch_vpngateserver),
    ]
    for source_name, fetcher in source_fetchers:
        try:
            fetched = fetcher()
            for candidate in fetched:
                raw_text = candidate.get("ovpn_text", "")
                candidate["requires_auth"] = bool(candidate.get("requires_auth", re.search(
                    r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", raw_text
                )))
                candidate.setdefault("username", "")
                candidate.setdefault("password", "")
            raw_candidates.extend(fetched)
            print(f"{source_name}: source completed with {len(fetched)} profiles")
        except Exception as exc:
            print(f"{source_name} source failed independently: {exc}")

    raw_counts = Counter(item["source"] for item in raw_candidates)
    print(f"Fetched raw candidates by source: {dict(raw_counts)}")

    # Step 3: Concurrent DNS pre-resolution and cert/speed-aware deduplication.
    deduped_map = deduplicate_candidates(raw_candidates)

    # Step 4: Strict OpenVPN allowlist sanitization & IP pinning only on unique surviving endpoints.
    unique_map = {}
    for key, candidate in deduped_map.items():
        try:
            patched = patch_ovpn_config(candidate["ovpn_text"], candidate["requires_auth"])
            candidate["ovpn_text"] = pin_remote_ip(patched, candidate["ip"], candidate["port"])
            unique_map[key] = candidate
        except ValueError:
            continue

    # Step 5: Parallel fast TCP/UDP OpenVPN control-channel health & cert probing.
    print(f"Checking health for {len(unique_map)} unique endpoints (TCP + UDP)...")
    healthy_servers = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        for res in executor.map(process_server, unique_map.values()):
            if res:
                healthy_servers.append(res)

    live_counts = Counter(s["source"] for s in healthy_servers)
    print(f"Live servers by source: {dict(live_counts)}")

    # Step 6: Filter unpublishable and high-latency (> MAX_PING_MS) endpoints BEFORE E2E.
    eligible_servers = filter_max_ping_servers(
        [server for server in healthy_servers if server.get("_publishable", True)]
    )

    # Step 7-8: Run history-prioritized, fail-closed OpenVPN E2E verification + speedtest.
    untested_e2e_ids: set[str] = set()
    publishable_servers = run_end_to_end_checks(
        eligible_servers,
        prev_history=prev_history,
        untested_ids_out=untested_e2e_ids,
    )
    publishable_servers = filter_max_ping_servers(
        [server for server in publishable_servers if server.get("_publishable", True)]
    )

    source_counts = Counter(str(server.get("source", "")).lower() for server in publishable_servers)
    print(
        "Per-source publishable servers: "
        + ", ".join(
            f"{label}={source_counts.get(slug, 0)}"
            for label, slug in (
                ("VPNGate", "vpngate"),
                ("RiseupVPN", "riseup"),
                ("CoopVPN", "coopvpn"),
                ("AutoOVPN", "autoovpn"),
                ("VPNBook", "vpnbook"),
                ("VPNGateServer", "vpngateserver"),
            )
        )
    )

    # Step 9: Fail-closed fleet safety guards (MIN_SERVERS_THRESHOLD + relative retention + provider wipeout).
    safety_ok, safety_message = check_fleet_drop_safety(
        publishable_servers,
        prev_meta=prev_meta,
        prev_history=prev_history,
    )
    if not safety_ok:
        print(safety_message)
        if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
            print(f"::error::{safety_message}")
        return 2

    # Step 10: GeoIP enrichment with 7-day cache and automatic HTTPS fallback.
    print(f"Running GeoIP lookup for {len(publishable_servers)} publishable live servers...")
    updated_geo_cache = enrich_with_geoip(publishable_servers, geo_cache=prev_history.get("geo_cache"))

    # Step 11: Update rolling uptime history (preserving untested_e2e_ids) and compute rebalanced scores.
    next_history = apply_history_and_scores(
        publishable_servers,
        prev_history,
        geo_cache=updated_geo_cache,
        untested_ids=untested_e2e_ids,
    )

    # Step 12: Deterministic sort, bundle integrity validation, and atomic staging swap.
    publishable_servers.sort(
        key=lambda x: (not x.get("e2e_verified", False), -x.get("score", 0), x["ping_ms"], x.get("id", ""))
    )
    write_output_bundle(publishable_servers, OUTPUT_DIR, history_state=next_history)

    meta_kb = os.path.getsize(os.path.join(OUTPUT_DIR, "servers_meta.json")) / 1024
    full_kb = os.path.getsize(os.path.join(OUTPUT_DIR, "servers.json")) / 1024
    print(
        f"Done! Saved {len(publishable_servers)} publishable servers -> "
        f"servers_meta.json ({meta_kb:.1f} KB), servers.json ({full_kb:.1f} KB), "
        f"and {len(publishable_servers)} individual .ovpn files in {OUTPUT_DIR}/configs/."
    )
    return 0
