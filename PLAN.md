# OneVpnServer Pipeline Execution Order & Fix Plan (`PLAN.md`)

This plan defines:
1. **Current vs. Proposed Pipeline Execution Order** (diagram + strict causal justification for why each step must precede the next).
2. **Dependency- and Risk-Ordered Fix Sequence** (**Data Safety -> Security & Integrity -> Correctness & Pipeline Order -> Performance -> Refactoring**), executed one commit per fix with failing-before / passing-after automated tests.
3. **Items Deferred to Owner ("Needs owner")** where fixing requires Android app (`UrRaihanX/OneVpn`) changes or product decisions.

---

## 1. Pipeline Execution Order: Current vs. Proposed

### 1.1 Current Execution Order (Flawed)

```mermaid
flowchart TD
    A["1. Scrape Raw Sources (fetch_vpngate, fetch_riseup)"] --> B["2. Patch EVERY Raw Profile (patch_ovpn_config)\n[Wastes CPU on duplicates/bad hosts; allows multi-remote & private IPv4]"]
    B --> C["3. Sequential DNS & Deduplicate (deduplicate_candidates)\n[Single-threaded DNS; expired cert can shadow valid cert]"]
    C --> D["4. Parallel Fast Probe (process_server)\n[Checks cert expiry + 3x socket RTT; keeps ping_ms > 800ms]"]
    D --> E["5. OpenVPN E2E + Tunnel Speedtest (run_end_to_end_checks)\n[BUG a: OpenVPN install failure returns unverified servers FAIL-OPEN]\n[BUG d: Wastes 360s budget on >800ms servers]\n[BUG e: No history loaded -> cannot prioritize stable servers]\n[BUG c: Budget timeout drops untested servers]"]
    E --> F["6. Filter MAX_PING_MS & _publishable (filter_max_ping_servers)\n[Too late: E2E already ran on high-ping servers]"]
    F --> G["7. Floor Check Only (len < MIN_SERVERS_THRESHOLD = 5)\n[BUG b: 86 -> 30 VPNGate outage passes & wipes Asian servers]"]
    G --> H["8. Load Previous History (load_uptime_history)\n[Too late to guide E2E queue or fleet-drop check]"]
    H --> I["9. GeoIP Lookup (enrich_with_geoip)\n[Plaintext HTTP ip-api only; _resolve_via_https unused]"]
    I --> J["10. Update Uptime & Score (apply_history_and_scores)\n[Marks E2E-budget-skipped healthy servers as '0' down;\n35/100 pts biased to US CI-runner ping]"]
    J --> K["11. Sort & Write Staging Bundle (write_output_bundle)\n[Redundant 2nd filter_max_ping_servers call]"]
    K --> L["12. Publish Job (update.yml / prune-dead-servers.yml)\n[No refs/heads/main guard; orphan force-push with NO rollback;\npartial CDN purge; README push race marks job failed]"]
```

### 1.2 Proposed Execution Order (Fail-Closed & Causally Ordered)

```mermaid
flowchart TD
    P1["1. Load Prior State First\n(load_uptime_history + load_previous_snapshot_meta)"] --> P2["2. Scrape Approved First-Party Providers\n(fetch_vpngate, fetch_riseup with HTTPS redirect guard)"]
    P2 --> P3["3. Parallel DNS Pre-Resolve + Cert-Aware Deduplication\n(pre_resolve_candidate_hosts -> deduplicate_candidates)"]
    P3 --> P4["4. Strict Profile Sanitization & IP Pinning\n(patch_ovpn_config + pin_remote_ip on unique public-IP candidates)"]
    P4 --> P5["5. Parallel Fast Health & Cert Probe\n(process_server -> extract_ovpn_cert_expiry + measure_endpoint_quality)"]
    P5 --> P6["6. Early Publishability & Max-Ping Filter\n(filter_max_ping_servers + _publishable BEFORE E2E)"]
    P6 --> P7["7. Pre-E2E Historical Stability Ranking\n(attach_historical_stability from Step 1 prev_history)"]
    P7 --> P8["8. Fail-Closed Parallel OpenVPN E2E + Speedtest\n(run_end_to_end_checks: fail-closed on missing OpenVPN;\nisolated tunovpn slots; records untested_ids separately)"]
    P8 --> P9["9. Fail-Closed Fleet Safety Guards\n(check_fleet_drop_safety: MIN_SERVERS_THRESHOLD + relative retention\n+ active-provider wipeout check vs Step 1 state)"]
    P9 --> P10["10. GeoIP Enrichment With Automatic HTTPS Fallback\n(enrich_with_geoip: 7d cache -> ip-api -> HTTPS ipwho.is/freeipapi)"]
    P10 --> P11["11. Accurate Rolling History & Rebalanced Scoring\n(apply_history_and_scores preserving untested_ids; reduced runner-ping bias)"]
    P11 --> P12["12. Deterministic Sort, Shared Bundle Validation & Atomic Write\n(write_output_bundle + validate_output_bundle)"]
    P12 --> P13["13. Main-Only Atomic Sign, data-prev Backup, Force-Push & CDN Purge\n(sign_manifest.py -> save refs/heads/data-prev -> push data ->\nretry jsDelivr purge incl. pruned .ovpn -> non-fatal README sync)"]
```

### 1.3 Why Each Step Must Come Before the Next

| Step | Must Precede | Technical Reason |
| :--- | :--- | :--- |
| **1. Load Prior State (`history.json` & `prev_meta.json`)** | Steps 7, 9, 10, 11 | Local file read (< 2ms) provides rolling uptime streaks for Step 7 E2E prioritization, baseline server/provider counts for Step 9 fleet-drop protection, and the 7-day `geo_cache` for Step 10. |
| **2. Scrape Approved Providers** | Step 3 | Raw profiles must be collected independently per provider so a single provider timeout never crashes collection of other providers. |
| **3. Parallel DNS Pre-Resolve & Cert-Aware Deduplication** | Steps 4 & 5 | Resolving hostnames concurrently prevents sequential 30s DNS stalls. Deduplicating by `(ip, port, proto)` while checking cert validity ensures an expired duplicate never shadows a live profile and eliminates redundant sanitization of duplicates. |
| **4. Strict Profile Sanitization & IP Pinning** | Steps 5 & 8 | Every unique candidate must have dangerous OpenVPN directives stripped, non-routable IPv4 addresses rejected, DNS leak filters injected, and `remote` pinned to the resolved IPv4 before probing, leak inspection, or OpenVPN execution. |
| **5. Parallel Fast Health & Cert Probe** | Step 6 | Lightweight 3-sample TCP/UDP OpenVPN control-channel probes (`2s` timeout) cheaply eliminate dead listeners and measure `ping_ms`, `jitter_ms`, and `packet_loss_percent` before spawning privileged `openvpn` processes. |
| **6. Early Publishability & `MAX_PING_MS` Filter** | Step 7 & 8 | Removing `_publishable == False` and `ping_ms > 800ms` servers *before* E2E prevents wasting the 360s E2E budget, TUN interfaces, and Cloudflare speedtest bandwidth on servers that cannot be published anyway. |
| **7. Pre-E2E Historical Stability Ranking** | Step 8 | Ordering each `(source, protocol)` E2E queue by proven rolling uptime (`prev_history`) ahead of raw US CI-runner RTT ensures long-lived reliable servers are verified first before `E2E_TIME_BUDGET_SECONDS` can expire. |
| **8. Fail-Closed E2E Tunnel & Egress Verification** | Steps 9, 10, 11 | Only real tunnel + HTTPS egress + IPv6 leak check proves a VPN profile actually routes traffic. Failing closed if OpenVPN installation fails prevents unverified servers from reaching Step 9+. Tracking `untested_ids` separately from `failed_ids` protects Step 11 history accuracy. |
| **9. Fail-Closed Fleet Safety Guards** | Steps 10, 11, 12 | Checking both `MIN_SERVERS_THRESHOLD` (`5`) and relative drop / provider wipeout *before* GeoIP API calls and disk writes aborts early (exit `2`) on upstream outages without burning GeoIP rate limits or overwriting `dist/`. |
| **10. GeoIP Enrichment (Cache + HTTPS Fallback)** | Step 11 & 12 | Running GeoIP *after* E2E and safety guards queries external APIs only for verified publishable survivors (~70 IPs instead of hundreds of raw candidates), maximizing cache hits and avoiding rate limits. |
| **11. Rolling History Update & Quality Scoring** | Step 12 | `compute_server_score` requires `e2e_verified`, `e2e_handshake_ms`, and `download_mbps` from Step 8. Preserving history for `untested_ids` avoids false downtime penalties. |
| **12. Sort, Bundle Validation & Atomic Staging Write** | Step 13 | Final scores determine manifest sort order; `validate_output_bundle` verifies path containment, SHA-256 hashes, no symlinks, and `servers_meta.json`/`servers.json` parity before atomic directory replacement. |
| **13. Main-Only Sign -> Save `data-prev` -> Push `data` -> Purge CDN -> Sync README** | Live Clients | Detached `.sig` files must sign final byte-identical manifests; `origin/data` must be backed up to `origin/data-prev` *before* force-pushing `data`; CDN cache purge must run *after* `data` push; cosmetic `README.md` updates run last and non-fatally so they can never fail an already-published snapshot. |

---

## 2. Ordered Fix Plan (Dependency & Risk Order)

Every fix below will be implemented as **one atomic commit** on `fix/pipeline-order` with a test written first that **fails before** the change and **passes after**, followed by running the full Python + Cloudflare Worker test suites.

### Tier 1: Data Safety First (Preventing Bad / Destructive Publishes)

1. **Fix 1 (`AUD-01`, Suspicion a) — Fail Closed When OpenVPN Client Cannot Be Installed**
   - **Files:** `fetch_servers.py`, `tests/test_server_audit_fixes.py`
   - **Change:** When `RUN_E2E_TESTS` is enabled and `install_openvpn_client()` returns `False`, if `E2E_REQUIRE_VERIFIED` is `True`, emit an error (`::error::` in GitHub Actions) and return `[]` instead of returning unverified `healthy_servers`.
   - **Risk / Dependency:** Zero schema change; blocks the most severe fail-open path immediately.

2. **Fix 2 (`AUD-02`, Suspicion b) — Relative Fleet-Drop & Provider-Wipeout Safety Guards**
   - **Files:** `fetch_servers.py`, `prune_dead_servers.py`, `.github/workflows/update.yml`, `tests/test_server_audit_fixes.py`, `tests/test_prune_dead_servers.py`
   - **Change:**
     - Add `check_fleet_drop_safety()` in `fetch_servers.py` comparing `publishable_servers` against `PREV_META_PATH` (exported in `update.yml` from `origin/data:servers_meta.json`, with fallback to `prev_history` latest-run live set when fresh `<= 3h`). Refuse to publish (exit `2`) if total servers drop below `MIN_SERVER_RETENTION_RATIO` (`0.50` when previous count `>= 10`) or if an entire previously-active provider (`>= 5` servers in previous snapshot) drops to `0`, unless `ALLOW_LARGE_SERVER_DROP=1` or previous snapshot is already stale (`> 3h`).
     - Add `MIN_PRUNE_RETENTION_RATIO` (`0.50` when `total_before >= 10`) in `prune_dead_servers.py` so a runner network blip dropping >50% of servers in one 5-minute tick triggers `needs_full_refresh=True` (exit `2`, keeping `data`) instead of mass-deleting live servers.

3. **Fix 3 (`AUD-07`, `AUD-11`) — Shared Fail-Closed Bundle Validator, Prune Path/SHA Integrity, and Atomic `sign_manifest.py`**
   - **Files:** `fetch_servers.py`, `prune_dead_servers.py`, `sign_manifest.py`, `.github/workflows/update.yml`, `.github/workflows/prune-dead-servers.yml`, `tests/test_prune_dead_servers.py`, `tests/test_server_audit_fixes.py`
   - **Change:**
     - Implement `validate_output_bundle()` checking symlink absence, `config_path` regex (`^configs/[A-Za-z0-9._-]+\.ovpn$`), directory containment, `config_sha256` match, `servers_meta.json` vs `servers.json` ID/count parity, minimum threshold, and `e2e_verified` invariant.
     - Enforce path & integrity validation in `prune_dead_servers.py` (failing closed if `servers.json` is missing a live record or `config_path` escapes `configs/`) and run `validate_output_bundle()` in both `update.yml` and `prune-dead-servers.yml`.
     - Harden `sign_manifest.py` to validate all required manifests as JSON objects with `"servers"` lists before writing `.sig` files atomically via temporary files + `os.replace`.

4. **Fix 4 (`AUD-03`, `AUD-04`, `AUD-11`, `AUD-13`, Suspicion f) — Main-Branch Publish Guard, `data-prev` Rollback Snapshot + `rollback_data.py`, Reliable CDN Purge, and Non-Fatal README Sync**
   - **Files:** `rollback_data.py` (new), `.github/workflows/update.yml`, `.github/workflows/prune-dead-servers.yml`, `.github/workflows/update-readme-dashboard.yml`, `.github/workflows/validate.yml`, `prune_dead_servers.py`, `tests/test_server_audit_fixes.py`
   - **Change:**
     - Gate `update.yml` `publish` job and `prune-dead-servers.yml` sign/publish/purge/auto-heal steps on `github.ref == 'refs/heads/main'`.
     - Save validated current `origin/data` commit to `refs/heads/data-prev` right before `git push --force origin data` in both publish workflows, and add `rollback_data.py` to verify a `data-prev` archive (manifests, `.sig` files, `config_sha256`) and prepare/execute safe rollback + CDN purge list.
     - Purge removed `.ovpn` paths on jsDelivr during `prune-dead-servers.yml`, add retry logic to jsDelivr purge calls, add 3-attempt push-race retry to `update-readme-dashboard.yml`, and prevent cosmetic `README.md` push exhaustion from failing an already-published `data` job.

### Tier 2: Operational & Security Correctness

5. **Fix 5 (`AUD-05`, `AUD-12`) — Fix Cloudflare Worker 5-Minute Infinite Stale-Heal Loop, Overlap Races, and Error Handling**
   - **Files:** `cloudflare-worker/src/index.js`, `cloudflare-worker/tests/worker.test.js`
   - **Change:**
     - Enforce a cooldown (`STALE_HEAL_COOLDOWN_MINUTES`, default `25`) in `runAutoHealCheck()` after any completed `update.yml` run before triggering `stale_heal_triggered`, eliminating the 5-minute dispatch & Telegram spam loop when upstream fails closed.
     - Check active (`in_progress`/`queued`) workflow runs before `*/30` dispatches `update.yml` and before `*/5` dispatches `prune-dead-servers.yml`.
     - Wrap `dispatchWorkflow`, `fetchLatestRuns`, and `fetchLiveMetadata` in `try/catch`, return HTTP `400` on invalid JSON in `POST /telegram`, and catch background errors in `ctx.waitUntil`.

6. **Fix 6 (`AUD-08`) — Harden OpenVPN Allowlist (`remote` & Private IPv4), LEAP HTTPS Redirects, and Single-Worker E2E Slot Isolation**
   - **Files:** `fetch_servers.py`, `tests/test_provider_publishing.py`, `tests/test_server_audit_fixes.py`
   - **Change:**
     - Enforce at most one `remote` directive and reject non-routable IPv4 addresses (`!is_routable_ipv4`) inside `_sanitize_ovpn_allowlist` even when `pinned_ip` is unset (`patch_ovpn_config`).
     - Prevent `fetch_leap_provider` from following redirects to non-HTTPS URLs or non-routable/private IP literals (`169.254.169.254`, `127.0.0.1`, RFC 1918).
     - Assign isolated `slot_id` (`tunovpn0`, policy routing table `120`, rule `1000`) even when `E2E_MAX_WORKERS == 1`, and clean any stale `ip rule del pref` before adding policy rules.

### Tier 3: Pipeline Order, Scoring Correctness & Performance

7. **Fix 7 (`AUD-06`, `AUD-10`, Suspicions c, d, e, g) — Reorder Pipeline Functions, Prioritize Proven Stable Servers in E2E, Preserve Untested History, and Rebalance Score**
   - **Files:** `fetch_servers.py`, `tests/test_phase2_features.py`, `tests/test_server_audit_fixes.py`
   - **Change:**
     - Move `load_uptime_history` (and `prev_meta` loading) to Step 1 of `main()`.
     - Filter `_publishable` and `filter_max_ping_servers` *before* `run_end_to_end_checks`.
     - Order E2E candidates per `(source, protocol)` group using historical reliability from `prev_history` (proven high-uptime servers first) + `_has_tls_key` + `ping_ms`.
     - Track `untested_ids` separately from `failed_ids` in `run_end_to_end_checks` (and avoid marking 0-attempt groups as failed when budget expires), passing `untested_ids` into `apply_history_and_scores` so budget-skipped healthy servers are never given a false `"0"` downtime bit.
     - Rebalance `compute_server_score` (`ping_pts` max `25`, `uptime_pts` max `30`, `speed_pts` max `15`, `stability_pts` max `15`, `e2e_pts` max `15` -> total `100`) to reduce US CI-runner geographic ping bias while keeping 0-100 compatibility.

8. **Fix 8 (`AUD-08`, `AUD-09`) — Concurrent DNS Pre-Resolution, Cert/Speed-Aware Deduplication, Deferred Patching, and Automatic HTTPS GeoIP Fallback**
   - **Files:** `fetch_servers.py`, `tests/test_provider_publishing.py`
   - **Change:**
     - Pre-resolve unique candidate hostnames in parallel before deduplication and avoid running `patch_ovpn_config` on discarded duplicates.
     - Prefer non-expired certificates and higher `speed_mbps` in `deduplicate_candidates` instead of letting an expired or 0-Mbps duplicate shadow a valid endpoint.
     - Automatically cascade any remaining unresolved GeoIP misses in `enrich_with_geoip` (when `GEO_PROVIDER="ip-api"`) through `_resolve_via_https` (`ipwho.is` -> `freeipapi.com`).

### Tier 4: Modular Refactoring Last (Zero Behavior Change)

9. **Fix 9 (`AUD-14`) — Split `fetch_servers.py` Into Focused `onevpn_core/*` Modules With Full Facade Compatibility**
   - **Files:** `fetch_servers.py`, `onevpn_core/__init__.py`, `onevpn_core/config.py`, `onevpn_core/net.py`, `onevpn_core/ovpn.py`, `onevpn_core/providers.py`, `onevpn_core/probing.py`, `onevpn_core/geoip.py`, `onevpn_core/e2e.py`, `onevpn_core/history.py`, `onevpn_core/bundle.py`, `onevpn_core/pipeline.py`, `.github/workflows/update.yml`, `.github/workflows/validate.yml`, `tests/test_module_architecture.py`
   - **Change:** Extract cohesive subsystems into `onevpn_core/*` while keeping `fetch_servers.py` as a backward-compatible facade (including runtime monkeypatch compatibility for all `mock.patch.object(fetch_servers, ...)` call sites and CLI `python fetch_servers.py`).

---

## 3. Items Requiring App Changes or Product Decisions ("Needs owner")

Per Phase 3 rules (*"If a fix needs app changes or a product decision, do not guess. List it under 'Needs owner'"*), the following items will **not** be guessed or broken on the server side:

1. **Android App Ed25519 Signature (`.sig`) & `config_sha256` Verification (`UrRaihanX/OneVpn`):**
   - `OneVpnServer` signs `servers_meta.json.sig` and `servers.json.sig` and publishes `config_sha256` per server, but `OneVpn/.../ServerRepository.kt` currently fetches `servers_meta.json` and `configs/*.ovpn` from `raw.githubusercontent.com` without verifying `.sig` or `config_sha256`. Adding signature enforcement requires shipping the corresponding Ed25519 public key in the Android app.
2. **Immutable Commit-SHA CDN URLs vs. Mutable `@data` Branch URLs:**
   - Switching `cdn_base_url` / `config_url` from `@data` to `@<commit_sha>` (or embedding signatures inside a v2 manifest envelope to eliminate two-file CDN race windows completely) requires a product/client decision, though `ServerRepository.kt` currently constructs `raw.githubusercontent.com/.../data/<config_path>?v=<last_updated_unix>`.
3. **On-Device UDP OpenVPN Reset Probing & Client-Side Score Re-Ranking (`client_ping`):**
   - `OneVpnServer` publishes `client_ping` (`method: tcp_connect | tcp_connect_companion | openvpn_udp_reset`), while `ServerRepository.kt:381-404` currently probes TCP `host:port` with fallback to TCP `443/80` and ICMP, and sorts UI lists by `(country, name)`. Using `client_ping` UDP probes and combining phone-measured RTT with server `uptime_percent`/`download_mbps` requires Android app changes.
4. **Regional Runner Location Decision:**
   - GitHub-hosted `ubuntu-latest` runners execute in US Azure regions by default. Running E2E/ping closer to primary users (e.g., an Asia-located self-hosted runner or multi-region probe) is an infrastructure/cost decision for the owner.
