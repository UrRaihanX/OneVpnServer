# OneVpnServer Full Technical Audit (`AUDIT.md`)

- **Audited Repository:** `UrRaihanX/OneVpnServer` (plus Android consumer `UrRaihanX/OneVpn` for wire-format compatibility)
- **Audited Baseline Commit (`main`):** `9c8b07500ee6f4a97cbfb2ea722530250fa3c8a7`
- **Audited Live Snapshot (`origin/data`):** `ddfb000a862f6f7a0262bec0bc2be4b72bdcd3a5` (`71` servers: `41` VPNGate, `30` RiseupVPN; `76` files total)
- **Working Branch:** `fix/pipeline-order` (branched from `origin/main`, no workflows triggered, no code changed during Phase 1)

---

## 1. Baseline Test Results

All existing syntax checks and unit tests were executed unmodified before any changes:

| Suite | Command | Result | Duration |
| :--- | :--- | :--- | :--- |
| Python bytecode compile | `python -m py_compile fetch_servers.py sign_manifest.py update_readme_dashboard.py notify_telegram.py prune_dead_servers.py` | **PASS** (0 errors) | < 0.1s |
| Python unit tests | `python -m unittest discover -s tests -v` | **PASS** (`71` tests, `0` failures) | `0.314s` |
| Cloudflare Worker tests | `npm --prefix cloudflare-worker test` (`node --test tests/worker.test.js`) | **PASS** (`5` tests, `0` failures) | `0.116s` |

---

## 2. Complete Real Call-Order Map (Triggers, Workflows, Jobs, and Functions)

### 2.1 External & Scheduled Triggers

| Trigger Source | Schedule / Event | Target | Inputs | Outputs / Side Effects | Failure Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cloudflare Worker (`onevpn-ops`)** `cloudflare-worker/src/index.js:296-327` | Cron `*/30 * * * *` | `POST .../workflows/update.yml/dispatches` (`ref: main`) | `GITHUB_PAT`, `GITHUB_REPOSITORY`, `GITHUB_REF` | Starts `update.yml` on `main` | Sends Telegram alert if HTTP != 204; uncaught exception if `fetch` throws |
| **Cloudflare Worker (`onevpn-ops`)** `cloudflare-worker/src/index.js:308-326` | Cron `*/5 * * * *` (skips `:00` & `:30`) | `runAutoHealCheck()` -> if `"healthy"`, dispatches `prune-dead-servers.yml` | Live `raw.githubusercontent.com/.../data/servers_meta.json`, last 2 `update.yml` runs | Dispatches `update.yml` if stale/failed, else dispatches `prune-dead-servers.yml` | **Bug (AUD-05):** If `ageMin > 45` during a persistent outage, bypasses `!prevAlsoFailed` and re-dispatches `update.yml` + spams Telegram every 5 minutes |
| **Cloudflare Worker (`onevpn-ops`)** `cloudflare-worker/src/index.js:338-367` | `POST /telegram` webhook | `handleTelegramCommand()` | `X-Telegram-Bot-Api-Secret-Token`, `TELEGRAM_CHAT_ID`, bot command | Replies with `/status`, `/servers`, `/countries`, or dispatches `/update`, `/prune`, `/heal` | 401 on bad secret; **Bug (AUD-12):** returns 500 on malformed JSON and leaves `ctx.waitUntil` promise without `.catch()` |
| **GitHub Actions `update.yml`** `.github/workflows/update.yml:3-12` | `push` to `main` (ignoring `*.md`), `schedule` (`17 */2 * * *`), `workflow_dispatch` | Jobs: `collect` -> `publish` -> `notify-failure` | `MANIFEST_SIGNING_PRIVATE_KEY`, `GITHUB_TOKEN`, `TELEGRAM_*` | Force-pushes orphan commit to `origin/data`, purges jsDelivr, commits `README.md` to `main` | `schedule` skips if `data` < 2700s old; **Bug (AUD-04):** `publish` runs even on non-`main` branches via `workflow_dispatch` |
| **GitHub Actions `prune-dead-servers.yml`** `.github/workflows/prune-dead-servers.yml:3-18` | `workflow_dispatch` (invoked every 5m by Worker or `/prune`) | Job: `prune` | Current `origin/data` archive, `MANIFEST_SIGNING_PRIVATE_KEY`, `GITHUB_TOKEN` | Re-probes published servers; if any fail and `>= 5` remain, re-signs & force-pushes `origin/data` and updates `README.md` | If `< 5` remain (exit 2), preserves `data`, dispatches `update.yml`, alerts Telegram; **Bug (AUD-04):** force-pushes `data` from non-`main` branches |
| **GitHub Actions `health-watchdog.yml`** `.github/workflows/health-watchdog.yml:3-46` | `schedule` (`23 */2 * * *`), `workflow_dispatch` | Job: `check-freshness` -> `notify_telegram.py check-stale` | `origin/data:servers_meta.json` (`--max-age-hours 6`) | Alerts Telegram & exits `2` if `last_updated_unix` > 6h old | Fails workflow run if `git fetch origin data` fails or snapshot is stale |
| **GitHub Actions `update-readme-dashboard.yml`** `.github/workflows/update-readme-dashboard.yml:3-50` | `workflow_dispatch` | Job: `update-dashboard` -> `update_readme_dashboard.py` | `origin/data:servers_meta.json`, `main:README.md` | Commits & pushes updated dashboard table to `main` | **Bug (AUD-13):** No retry loop on `git push origin HEAD:main` race |
| **GitHub Actions `validate.yml`** `.github/workflows/validate.yml:3-34` | `pull_request` to `main`, `push` to `main` (ignoring `*.md`) | Job: `test` | Repo source | Runs `py_compile`, Python `unittest`, Worker `npm test` | Fails CI check on non-zero exit |

### 2.2 Detailed Function Call Order Inside `update.yml` (`fetch_servers.py` -> `sign_manifest.py`)

1. **`update.yml` Job `collect`** (`ubuntu-latest`, `contents: read`):
   - `schedule_guard` (`update.yml:34-51`): On `schedule` event only, fetches `origin/data:servers_meta.json` and exits early (`should_run=false`) if `now - last_updated_unix < 2700s`.
   - `py_compile` + `unittest` (`update.yml:64-70`).
   - `Load previous uptime history` (`update.yml:72-80`): Fetches `origin/data:history.json` -> `prev_history.json` (note: **does not** export `prev_meta.json` for fleet-drop comparison).
   - **`fetch_servers.main()`** (`fetch_servers.py:2495-2579`):
     1. **Source Scraping & Immediate Sanitization (`2501-2523`):**
        - Calls `fetch_vpngate()` (`841-875`) -> GET `https://www.vpngate.net/api/iphone/`, base64-decodes column 14, converts `row[4]` bps to `speed_mbps`.
        - Calls `fetch_riseup()` (`1063-1066`) -> `fetch_leap_provider()` (`880-1060`) -> GET `provider.json`, CA PEM, `eip-service.json`, shared `/cert`, emits UDP + TCP profiles per gateway.
        - Runs `patch_ovpn_config(raw_text, requires_auth)` (`767-839` -> `_sanitize_ovpn_allowlist` `1178-1391`) on **every** raw candidate before deduplication or cert-expiry filtering.
        - Failure behavior: Per-provider exceptions are caught and logged (`2521-2522`); malformed profiles raising `ValueError` are skipped (`2516-2517`).
     2. **Endpoint Extraction, DNS Resolution & Deduplication (`2527` -> `deduplicate_candidates` `2471-2492`):**
        - Calls `extract_server_endpoint(ovpn_text)` (`195-220`) -> `resolve_host(raw_host)` (`160-175`, **single-threaded blocking `socket.gethostbyname`**) -> checks `is_routable_ipv4` (`142-150`).
        - Rewrites `remote` directive via `pin_remote_ip()` (`178-192`).
        - Deduplicates by `(ip, port, proto)` keeping `source_priority` (`vpngate: 0`, `riseup: 1`), ignoring whether the winning duplicate has an expired certificate or lower throughput.
     3. **Parallel Fast Probe (`2530-2535` -> `process_server` `2318-2396`):**
        - 30 threads (`MAX_WORKERS=30`).
        - `extract_ovpn_cert_expiry()` (`2124-2133`): drops profiles whose `<cert>` or `<ca>` `not_valid_after <= now`.
        - `measure_endpoint_quality()` (`309-346` -> `check_server_health` `303-306` -> `check_tcp_health` `223-265` / `check_udp_health` `269-301`): 3 rapid socket/OpenVPN-HARD_RESET probes (`HEALTH_CHECK_TIMEOUT=2.0s`), fast-failing on sample 1. Computes median `ping_ms`, `jitter_ms`, `packet_loss_percent`.
        - **Does NOT reject `ping_ms > MAX_PING_MS` or `_publishable == False` here.**
     4. **End-to-End OpenVPN Verification (`2539` -> `run_end_to_end_checks` `1916-2090`):**
        - Checks `RUN_E2E_TESTS` (`1918`).
        - Calls `install_openvpn_client()` (`1075-1100`): **if `False`, returns unverified `healthy_servers` (`1924-1926`) — FAIL-OPEN!**
        - Groups by `(source, protocol)` and sorts each group ONLY by `(0 if _has_tls_key else 1, ping_ms)` (`1943-1946`) — **uptime history has not been loaded yet, and `> MAX_PING_MS` servers are still inside the queue**.
        - Round-robin interleaves groups across `E2E_MAX_WORKERS=10` isolated policy-routing slots (`tunovpn0..9`, tables `120..129`, rules `1000..1009`) up to `E2E_TIME_BUDGET_SECONDS=360s`.
        - Per candidate: `run_openvpn_end_to_end()` (`1561-1910`) builds `make_safe_test_profile()` (`1394-1420`), runs `sudo openvpn`, verifies `https://api.ipify.org` egress over `tunovpnN`, checks live IPv6 leak on `tunovpnN`, and runs Cloudflare download/upload speedtests (`run_tunnel_speedtest` `1494-1558`).
        - Filters results (`2071-2083`): with `E2E_REQUIRE_VERIFIED=True` (default), drops every server without `e2e_verified is True` — **including healthy servers never tested because `E2E_TIME_BUDGET_SECONDS` expired**.
     5. **Post-E2E Max-Ping Filter (`2541` -> `filter_max_ping_servers` `2093-2098`):**
        - Drops `_publishable == False` and `ping_ms > MAX_PING_MS` (`800ms`) *after* E2E already spent tunnel & speedtest budget on them.
     6. **Minimum Server Floor Guard (`2545-2553`):**
        - Checks `len(publishable_servers) < MIN_SERVERS_THRESHOLD` (`5`). Exits `2` on failure. **No relative drop check against previous live fleet size.**
     7. **Late Uptime History Load (`2555` -> `load_uptime_history` `2154-2187`):**
        - Loads `prev_history.json` (`servers` rolling `"0"/"1"` bitstrings + `geo_cache`).
     8. **GeoIP Enrichment (`2558` -> `enrich_with_geoip` `638-764`):**
        - Applies 7-day `geo_cache`, queries `http://ip-api.com/batch` (plaintext HTTP) with fallback to `http://ip-api.com/json/{ip}` (same host, plaintext HTTP); **never cascades to `_resolve_via_https` (`ipwho.is` / `freeipapi.com`)** when `GEO_PROVIDER="ip-api"`.
     9. **History Update & Quality Scoring (`2560-2564` -> `apply_history_and_scores` `2247-2315`):**
        - Appends `"1"` for `publishable_servers` and `"0"` for all absent IDs in `prev_history` (**falsely penalizing healthy servers that were skipped when E2E budget ran out**), then computes `compute_server_score()` (`2190-2244`).
     10. **Sort & Atomic Staging Write (`2566-2569` -> `write_output_bundle` `2399-2469`):**
         - Sorts by `(not e2e_verified, -score, ping_ms)`.
         - Re-runs `filter_max_ping_servers`, verifies source in `{"vpngate", "riseup"}`, writes `configs/*.ovpn`, `servers_meta.json`, `servers.json`, `history.json` into `.onevpn-staging-*` and atomically swaps `dist/`.
2. **`update.yml` Job `publish`** (`ubuntu-latest`, `contents: write`, runs if `has_bundle == 'true'`):
   - Downloads `onevpn-server-bundle` -> `dist/`.
   - Inline Python validation (`update.yml:140-170`): checks no symlinks, `len(servers) >= 5`, `meta` count == `full` count, `config_path` regex, SHA-256 match. (**Does not check `e2e_verified` or relative drop vs `origin/data`.**)
   - `sign_manifest.py dist` (`update.yml:171-174`): writes Ed25519 signatures `servers_meta.json.sig` and `servers.json.sig`.
   - `git init -b data && git push --force origin data` (`update.yml:176-194`): **destroys previous `origin/data` commit with no backup ref**.
   - Sequential `curl` purges to `purge.jsdelivr.net` (`update.yml:195-204`) with `|| true`.
   - Commits updated `README.md` dashboard to `main` (`update.yml:205-235`); **exits `1` if `README.md` push fails even though `data` is already published**.

---

## 3. Verification of Suspicions (`a` through `g`)

| ID | Suspicion | Verdict | Evidence & Analysis |
| :---: | :--- | :---: | :--- |
| **a** | `run_end_to_end_checks` returns unverified servers if OpenVPN installation fails, so they get published. | **CONFIRMED (TRUE)** | In `fetch_servers.py:1924-1926`, when `install_openvpn_client()` (`1075-1100`) returns `False` (e.g., transient Ubuntu apt mirror 503/timeout on GitHub runner), `run_end_to_end_checks` immediately executes `return healthy_servers`, bypassing line `2071` (`if E2E_REQUIRE_VERIFIED:`). Neither `fetch_servers.py:main()` nor `update.yml:140-170` re-checks `E2E_REQUIRE_VERIFIED`, so `e2e_verified=False` probe-only servers are signed and force-pushed to `origin/data` (**fail-open**). |
| **b** | Only `MIN_SERVERS_THRESHOLD=5` protects against a sudden large drop in servers. | **CONFIRMED (TRUE)** | `fetch_servers.py:27, 2545`, `prune_dead_servers.py:24, 158`, and `update.yml:152-153` check only `< 5`. **Production proof in `origin/data:history.json`:** across the last 24 runs, live server counts were `[71, 85, 30, 86, 87, 92, ...]`. Three runs ago (`offset -3`), VPNGate had a transient failure (`56 -> 0` VPNGate servers), dropping total servers from `86` to `30` (a **65.1% drop** and 100% loss of all Asian servers). Because `30 >= 5`, the pipeline overwrote `origin/data` and recorded a false `"0"` outage on all 56 VPNGate servers. |
| **c** | When `E2E_TIME_BUDGET_SECONDS` runs out, untested servers are dropped. | **CONFIRMED (TRUE)** | In `fetch_servers.py:1992-1993` & `2002-2003`, once `time.monotonic() >= overall_deadline` (`360s`), `_run_one` returns immediately without testing remaining queued servers. They retain `e2e_verified: False` (`2379`) and are stripped at lines `2071-2077` when `E2E_REQUIRE_VERIFIED=True` (confirmed by `tests/test_server_audit_fixes.py:351-377`). Worse, `apply_history_and_scores` (`2284-2297`) then treats those untested-but-healthy servers as dead and appends `"0"` to their uptime history. |
| **d** | `filter_max_ping_servers` runs after E2E, wasting tests on servers that get removed. | **CONFIRMED (TRUE)** | `process_server` (`2318-2396`) keeps alive servers with `ping_ms > 800`. `main()` runs `run_end_to_end_checks(healthy_servers)` at line `2539` (full OpenVPN handshake + egress check + Cloudflare download/upload speedtest) and only calls `filter_max_ping_servers(...)` afterwards at line `2541` (and a second redundant time inside `write_output_bundle` at line `2402`). |
| **e** | Uptime history is loaded after E2E, so it cannot prioritize stable servers. | **CONFIRMED (TRUE)** | `run_end_to_end_checks` runs at `fetch_servers.py:2539`, while `prev_history = load_uptime_history(HISTORY_INPUT_PATH)` is called 16 lines later at `fetch_servers.py:2555`. Inside `run_end_to_end_checks` (`1943-1946`), candidates are sorted only by `(_has_tls_key, ping_ms)`, giving brand-new or chronically flapping servers equal/higher priority than servers with 48/48 (`100%`) proven uptime. |
| **f** | The force-pushed `data` branch has no rollback. | **CONFIRMED (TRUE)** | Both `update.yml:182-193` and `prune-dead-servers.yml:92-103` execute `git init -b data` (creating a parentless root commit) followed by `git push --force origin data`. Verified via `git log origin/data`: only 1 commit (`ddfb000`) exists on `origin/data`, with no `data-prev` backup ref and no rollback script/workflow. |
| **g** | Ping is measured from the CI runner, not from the user's phone. | **CONFIRMED (TRUE, nuanced)** | `measure_endpoint_quality()` (`fetch_servers.py:309-346`) runs on GitHub's `ubuntu-latest` runner (typically US Azure). While the Android app (`OneVpn/.../ServerRepository.kt:224, 381-404`) ignores `ping_ms` from JSON and re-probes TCP/ICMP RTT from the phone, **the server pipeline uses CI-runner `ping_ms` for 4 critical decisions**: (1) dropping servers `> 800ms`, (2) ordering the E2E queue (`1945`), (3) awarding **35 out of 100 points** in `compute_server_score` (`2192-2202`), and (4) sorting `servers_meta.json` (`2567`). As verified on `origin/data`, Montreal (`70ms` from US runner) scores `93` while Asian servers close to Bangladesh users are penalized by trans-Pacific runner RTT. |

---

## 4. Complete Catalogue of Problems Found

### AUD-01 — Fail-Open Publication of Unverified Servers When OpenVPN Client Is Unavailable
- **Severity:** **CRITICAL**
- **File & Line:** `fetch_servers.py:1075-1100`, `fetch_servers.py:1924-1926`, `.github/workflows/update.yml:140-170`
- **Evidence:** `if not install_openvpn_client(): return healthy_servers` skips `if E2E_REQUIRE_VERIFIED:` (`fetch_servers.py:2071`). `update.yml` pre-publish validation never checks `e2e_verified`.
- **Impact:** A transient Ubuntu `apt-get update` mirror failure on GitHub Actions causes hundreds of unverified socket-probe servers (including servers failing `AUTH_FAILED` or with dead TUN routing) to overwrite verified production servers on `origin/data`.
- **Proposed Fix:** When `E2E_REQUIRE_VERIFIED` is `True` (and `RUN_E2E_TESTS` is enabled), `run_end_to_end_checks` must fail closed (return `[]` and log `::error::`) if `install_openvpn_client()` fails, and pre-publish validation must reject unverified records when `E2E_REQUIRE_VERIFIED=1`.

### AUD-02 — Missing Relative Fleet-Drop & Provider-Wipeout Guard (`MIN_SERVERS_THRESHOLD=5` Only)
- **Severity:** **HIGH**
- **File & Line:** `fetch_servers.py:27, 2545-2553`, `prune_dead_servers.py:24, 158-166`, `.github/workflows/update.yml:72-80, 152-154`
- **Evidence:** Only `< 5` blocks publication. Proven in `origin/data:history.json` where a 1-run VPNGate outage dropped live servers from `86 -> 30` (`0` VPNGate, `30` RiseupVPN) and overwrote `origin/data`. Similarly, `prune_dead_servers.py` can delete `66` of `71` servers (`93%` drop) in a single 5-minute tick if a runner experiences transient packet loss.
- **Proposed Fix:** Export previous `servers_meta.json` (`PREV_META_PATH`) alongside `prev_history.json` in `update.yml` (with fallback to `prev_history` last-run count). Add a fail-closed relative retention guard in both `fetch_servers.py` (`MIN_SERVER_RETENTION_RATIO=0.50` when previous count `>= 10`, plus active-provider wipeout check unless `ALLOW_LARGE_SERVER_DROP=1` or previous snapshot is already stale `> 3h`) and `prune_dead_servers.py` (`MIN_PRUNE_RETENTION_RATIO=0.50` when `total_before >= 10`, triggering `needs_full_refresh=True` instead of blind mass deletion).

### AUD-03 — Destructive Orphan Force-Push to `data` With Zero Rollback Mechanism
- **Severity:** **HIGH**
- **File & Line:** `.github/workflows/update.yml:176-194`, `.github/workflows/prune-dead-servers.yml:83-104`
- **Evidence:** Both workflows run `git init -b data` and `git push --force origin data` without preserving the previous `origin/data` commit ref.
- **Impact:** Any bad or corrupted push permanently orphans the last known-good signed snapshot and `configs/*.ovpn` bundle; operators have no fast rollback path.
- **Proposed Fix:** Before force-pushing `origin/data`, fetch current `origin/data` and atomically save its validated commit to `refs/heads/data-prev` (`git push --force origin FETCH_HEAD:refs/heads/data-prev`), keeping repository storage bounded to O(1) (2 commits max) while enabling 1-command rollback. Add a tested `rollback_data.py` helper (dry-runnable & validating signatures/manifests before restore).

### AUD-04 — Non-`main` Workflow Runs Can Force-Push Live Production `data` Branch
- **Severity:** **HIGH**
- **File & Line:** `.github/workflows/update.yml:113-115, 176-194`, `.github/workflows/prune-dead-servers.yml:77-114`
- **Evidence:** `update.yml:206` and `prune-dead-servers.yml:116` gate `README.md` updates on `github.ref == 'refs/heads/main'`, **but do not gate `publish` / `git push --force origin data` on `github.ref == 'refs/heads/main'`**.
- **Impact:** Running `workflow_dispatch` on an unmerged test/feature branch overwrites live production VPN servers consumed by Android users.
- **Proposed Fix:** Gate the `publish` job in `update.yml` and the sign/publish/purge steps in `prune-dead-servers.yml` on `github.ref == 'refs/heads/main'`.

### AUD-05 — Cloudflare Worker Infinite 5-Minute Retry & Telegram Spam Loop When Data Is Stale
- **Severity:** **HIGH**
- **File & Line:** `cloudflare-worker/src/index.js:213-236`, `cloudflare-worker/src/index.js:299-326`
- **Evidence:** In `runAutoHealCheck()`, lines `217-218` prevent retrying a failed `update.yml` more than once (`!prevAlsoFailed`), **but execution immediately falls through to line `228` (`if (ageMin > staleLimitMin)`)**, which has zero check on `latestRun` completion time or consecutive failures. In addition, `*/30` (`line 300`) dispatches `update.yml` without checking if `update.yml` is already `in_progress`/`queued`, and `*/5` (`line 321`) dispatches `prune-dead-servers.yml` without checking if `prune-dead-servers.yml` is already running/queued.
- **Impact:** Whenever `fetch_servers.py` legitimately fails closed to protect old data for > 45 minutes, the `*/5` cron triggers `update.yml` and sends a Telegram alert **every 5 minutes** (12x/hour), burning GitHub Actions minutes and risking upstream IP bans.
- **Proposed Fix:** Enforce a minimum cooldown since the last `update.yml` attempt (e.g. `25` minutes, matching the `*/30` cadence) before `stale_heal_triggered` re-dispatches `update.yml`; skip duplicate dispatches in `*/30` and `*/5` when the target workflow already has an `in_progress` or `queued` run; wrap Worker network/JSON calls (`dispatchWorkflow`, `fetchLatestRuns`, `fetchLiveMetadata`) in `try/catch`.

### AUD-06 — Broken Pipeline Order: History Loaded Too Late, `MAX_PING_MS` Filtered After E2E, and Untested Budget-Skipped Servers Penalized as Down
- **Severity:** **HIGH**
- **File & Line:** `fetch_servers.py:1939-2090, 2247-2315, 2527-2569`
- **Evidence:**
  1. `filter_max_ping_servers` runs at `2541` *after* `run_end_to_end_checks` (`2539`).
  2. `load_uptime_history` runs at `2555` *after* `run_end_to_end_checks` (`2539`).
  3. Servers skipped when `E2E_TIME_BUDGET_SECONDS` expires are dropped from `publishable_servers` (`2071-2077`) and then given a `"0"` downtime bit in `apply_history_and_scores` (`2284-2297`).
  4. When `E2E_TIME_BUDGET_SECONDS` expires before a `(source, proto)` group gets `1` attempt (`stats["attempts"] == 0`), lines `2047-2058` misclassify the group as `failed_groups` ("all 0 attempted candidate(s) failed").
- **Impact:** E2E tunnel time and Cloudflare speedtest bandwidth are wasted on `> 800ms` and unstable servers; reliable long-lived servers queued behind them get dropped when the 360s budget expires and have their `uptime_percent` corrupted by fake `"0"` bits.
- **Proposed Fix:** Reorder `main()` so `load_uptime_history` runs **first**, `filter_max_ping_servers` + `_publishable` filtering runs **before** E2E, E2E candidate queues prioritize proven stable servers from `prev_history`, `run_end_to_end_checks` tracks `untested_ids` separately from `failed_ids` (and does not mark 0-attempt groups as failed), and `apply_history_and_scores` preserves prior history for `untested_ids` without appending fake `"0"` downtime.

### AUD-07 — `prune_dead_servers.py` Lacks Path-Traversal / Integrity Validation and Desynchronizes `config_sha256` / `servers.json`
- **Severity:** **HIGH (Security & Data Integrity)**
- **File & Line:** `prune_dead_servers.py:97, 136-147, 179-201`, `.github/workflows/prune-dead-servers.yml:77-114`
- **Evidence:**
  1. `prune_dead_servers.py:180-186` joins `srv.get("config_path")` directly into `input_dir` and `staging_dir` without checking `^configs/[A-Za-z0-9._-]+\.ovpn$`, symlink absence, `abspath` containment, or `config_sha256`.
  2. If an ID in `servers_meta.json` is missing from `servers.json`, `kept_meta` and `kept_full` silently diverge in length (`136-147`), and `prune-dead-servers.yml` has no pre-publish bundle validation step.
  3. `prune-dead-servers.yml:105-114` purges jsDelivr for the 4 manifest/sig files, **never purging removed `configs/<dead_id>.ovpn` URLs**.
- **Proposed Fix:** Extract a shared bundle integrity validator used by `fetch_servers.py`, `prune_dead_servers.py`, and both publish workflows (enforcing `config_path` regex, path containment, symlink rejection, `config_sha256` match, `meta`/`full` parity, and minimum count). Emit `removed_config_paths` / purge removed `.ovpn` files on jsDelivr during prune.

### AUD-08 — OpenVPN Sanitizer & LEAP Provider Hardening Gaps (Multi-`remote`, Private IPv4 in `patch_ovpn_config`, `E2E_MAX_WORKERS=1` `tun0` Collision, HTTPS->HTTP Redirects)
- **Severity:** **MEDIUM-HIGH (Security)**
- **File & Line:** `fetch_servers.py:777-784, 885-920, 1258-1282, 1618-1687, 1704-1710, 2006`
- **Evidence:**
  1. `_sanitize_ovpn_allowlist` (`1269-1282`) does not check `if not remote_emitted:` when `pinned_ip` is omitted and `patch_ovpn_config` sets `reject_non_public_ip=False` (`783`), allowing `patch_ovpn_config` to emit multiple `remote` lines or private/loopback/link-local IPv4 literals (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`).
  2. `fetch_leap_provider` (`885-920`) validates `startswith("https://")` on `api_uri` and `ca_cert_uri`, but `requests.get` allows 301/302 redirects to `http://` or non-routable private/metadata IPs.
  3. `run_end_to_end_checks` (`2006`) sets `slot_id = None` when `workers == 1`, falling back (`1679-1686`) to scraping the first `tun\d+` interface in `ip -o link show` and mutating the runner's main routing table instead of using isolated `tunovpn0` + policy table `120`.
  4. `deduplicate_candidates` (`2475-2491`) runs `socket.gethostbyname` sequentially without timeout and lets an expired-cert duplicate shadow a valid-cert duplicate from the same or higher-priority source.
- **Proposed Fix:** Enforce single `remote` emission and `is_routable_ipv4` rejection for IPv4 literals in `_sanitize_ovpn_allowlist`; guard `fetch_leap_provider` against non-HTTPS / non-routable redirect targets; always assign isolated `slot_id` (`tunovpn0`, table `120`) even when `workers == 1` (cleaning stale `ip rule pref` first); resolve hostnames concurrently/safely and prefer non-expired certificates + higher speed during deduplication.

### AUD-09 — GeoIP Plaintext HTTP Single-Host Dependency (`_resolve_via_https` Unused in Default Mode)
- **Severity:** **MEDIUM**
- **File & Line:** `fetch_servers.py:356-357, 715-758`
- **Evidence:** When `GEO_PROVIDER="ip-api"` (default), `post_geo_batch` failures fall back only to `_resolve_via_ipapi_single` (`http://ip-api.com/json/{ip}`), never cascading unresolved IPs to `_resolve_via_https` (`https://ipwho.is` -> `https://freeipapi.com`).
- **Impact:** When `ip-api.com` blocks or rate-limits a shared GitHub Actions runner IP (or experiences downtime), servers are published with `geo_ok: False`, `city: None`, `isp: "Unknown"` despite two working HTTPS GeoIP fallbacks already existing in the codebase.
- **Proposed Fix:** After `ip-api` batch + single-IP fallback, automatically cascade any remaining unresolved servers (`geo_ok == False`) through `_resolve_via_https`.

### AUD-10 — CI-Runner Latency Over-Weighted (35/100 pts) in Global `score` & Manifest Ordering
- **Severity:** **MEDIUM**
- **File & Line:** `fetch_servers.py:1943-1946, 2190-2244, 2566-2568`
- **Evidence:** `compute_server_score` awards `35` points to CI-runner `ping_ms` (`<= 50ms` from US GitHub runner gets 35 pts; `200ms` Asian server gets `28` pts) and only `25` points to rolling `uptime_percent` and `10` points to throughput.
- **Impact:** Servers physically near US GitHub runners systematically outrank high-throughput, 100%-uptime Asian servers for users in Bangladesh/Asia, and get preferential E2E slots.
- **Proposed Fix:** Rebalance `compute_server_score` (keeping 0-100 range and monotonic latency behavior for existing tests) so proven uptime stability, E2E verification/throughput, and packet-loss/jitter stability carry higher weight relative to runner-location RTT, while prioritizing historical stability ahead of runner RTT in E2E queue ordering. Document client-side scoring / `client_ping` adoption under **Needs owner** (requires Android app changes).

### AUD-11 — CDN Cache & Detached Signature (`.sig`) Mismatch Window + Android Client Not Verifying `.sig`
- **Severity:** **MEDIUM-HIGH**
- **File & Line:** `.github/workflows/update.yml:195-204`, `.github/workflows/prune-dead-servers.yml:105-114`, `sign_manifest.py:36-50`, Android `OneVpn/.../ServerRepository.kt:110-114, 308-311`
- **Evidence:**
  1. `sign_manifest.py` writes `.sig` files non-atomically without pre-validating JSON manifests.
  2. Workflows purge `servers_meta.json` and `servers_meta.json.sig` via separate sequential `curl ... || true` calls against mutable `@data`; a failed/delayed `.sig` purge causes transient Ed25519 mismatch against freshly purged `.json` (and Riseup client cert rotation under the same `config_path` causes transient `.ovpn` `config_sha256` mismatch on cached `@data` URLs).
  3. Inspection of `UrRaihanX/OneVpn` (`ServerRepository.kt`) shows the Android app fetches `raw.githubusercontent.com/.../data/servers_meta.json` and `configs/*.ovpn?v=<last_updated_unix>` **without checking `servers_meta.json.sig` or `config_sha256`**.
- **Proposed Fix:**
  - **Server-side (fixable now):** Make `sign_manifest.py` validate all required manifests as JSON and write `.sig` files atomically via temp files; add retry + HTTP status checking to jsDelivr cache purges (including pruned `.ovpn` paths).
  - **Cross-repo / App-side ("Needs owner"):** Embed Ed25519 public key verification + `config_sha256` verification in the Android app and switch `cdn_base_url` / `config_url` (or an additive `immutable_cdn_base_url`) to commit-SHA-pinned URLs once the app supports it.

### AUD-12 — Cloudflare Worker Error Handling & Webhook Resilience Gaps
- **Severity:** **MEDIUM**
- **File & Line:** `cloudflare-worker/src/index.js:71-114, 346, 361-364`
- **Evidence:**
  1. `request.json()` (`346`) is outside a dedicated `400 Bad Request` parse handler, returning `500` on invalid JSON and causing Telegram webhook retry loops.
  2. `ctx.waitUntil((async () => { ... })())` (`361-364`) has no `try/catch`, while `dispatchWorkflow`, `fetchLatestRuns`, and `fetchLiveMetadata` (`71-114`) do not catch network or JSON parse errors.
- **Proposed Fix:** Return HTTP `400` on invalid webhook JSON, add `try/catch` structured error handling inside `dispatchWorkflow`, `fetchLatestRuns`, `fetchLiveMetadata`, and wrap the `ctx.waitUntil` command handler in `try/catch`.

### AUD-13 — `README.md` Sync Failure Marks `publish` Job Failed After `data` Is Already Live (+ Missing Retry in `update-readme-dashboard.yml`)
- **Severity:** **MEDIUM**
- **File & Line:** `.github/workflows/update.yml:205-236`, `.github/workflows/prune-dead-servers.yml:115-145`, `.github/workflows/update-readme-dashboard.yml:33-50`
- **Evidence:** In `update.yml:235`, if `README.md` push fails after 3 retries, `publish` exits `1` *after* `origin/data` was already updated (`193`), triggering false `Pipeline Failure` Telegram alerts and Worker auto-heal re-runs of the full 15-minute collector. Meanwhile `update-readme-dashboard.yml:49` lacks the 3-attempt fetch/rebase retry loop entirely.
- **Proposed Fix:** Add the 3-attempt fetch/rebase retry loop to `update-readme-dashboard.yml`, and emit a GitHub Actions `::warning::` (non-fatal exit `0`) if cosmetic `README.md` sync still loses a push race after `origin/data` has already published cleanly.

### AUD-14 — Monolithic 2,583-Line `fetch_servers.py` Mixing Scraping, Crypto/Sanitization, Probing, E2E Routing, GeoIP, Scoring, and I/O
- **Severity:** **LOW-MEDIUM (Maintainability)**
- **File & Line:** `fetch_servers.py:1-2583`
- **Evidence:** All 7 distinct subsystems reside in one 2,583-line module with shared globals, making isolated reasoning and ordering guarantees error-prone.
- **Proposed Fix:** After all behavioral fixes and tests pass (Phase 3 final step), split `fetch_servers.py` into focused internal modules (`onevpn_core/*`) while preserving `fetch_servers.py` as a 100%-compatible facade re-exporting every public symbol and CLI entry point.
