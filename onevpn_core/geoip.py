"""GeoIP enrichment with 7-day persistent cache and automatic HTTPS fallback cascade."""

from concurrent.futures import ThreadPoolExecutor
import re
import threading
import time
from urllib.parse import quote
import requests

from .config import (
    GEO_BATCH_SIZE,
    GEO_CACHE_MAX_ENTRIES,
    GEO_CACHE_TTL_SECONDS,
    GEO_FIELDS,
    GEO_HTTPS_FALLBACK_URL,
    GEO_HTTPS_PRIMARY_URL,
    GEO_HTTPS_WORKERS,
    GEO_MAX_RETRIES,
    GEO_MIN_INTERVAL,
    GEO_PROVIDER,
    GEO_SINGLE_MIN_INTERVAL,
    GEO_SINGLE_URL,
    GEO_URL,
    HEADERS,
)
from .net import (
    country_code_to_emoji,
    country_code_to_flag_url,
    is_public_ipv4,
    normalize_country_code,
)


def _header_int(headers, name, default):
    try:
        return int(headers.get(name, default))
    except (TypeError, ValueError):
        return default


def post_geo_batch(payload: list):
    """POST one batch to ip-api. Retries on 429/network errors. Returns (rows, headers) or (None, {})."""
    for attempt in range(GEO_MAX_RETRIES):
        try:
            res = requests.post(GEO_URL, params={"fields": GEO_FIELDS}, json=payload, timeout=(6, 15))
        except requests.RequestException as exc:
            print(f"GeoIP request error (attempt {attempt + 1}): {exc}")
            time.sleep(2 * (attempt + 1))
            continue
        if res.status_code == 429:
            wait_sec = min(_header_int(res.headers, "X-Ttl", 5) + 1, 65)
            print(f"GeoIP rate limited; waiting {wait_sec}s (attempt {attempt + 1})")
            time.sleep(wait_sec)
            continue
        if res.status_code != 200:
            print(f"GeoIP HTTP {res.status_code} (attempt {attempt + 1})")
            time.sleep(2 * (attempt + 1))
            continue
        try:
            rows = res.json()
        except ValueError:
            print("GeoIP returned invalid JSON")
            continue
        if isinstance(rows, list):
            return rows, res.headers
    return None, {}


def fetch_ipapi_single(ip: str) -> tuple[dict | None, dict]:
    """GET one IP from ip-api.com single-IP endpoint (separate 45 req/min quota)."""
    if not is_public_ipv4(ip):
        return None, {}
    url = GEO_SINGLE_URL.format(ip=quote(ip, safe=""))
    for attempt in range(2):
        try:
            res = requests.get(url, params={"fields": GEO_FIELDS}, headers=HEADERS, timeout=(5, 10))
        except requests.RequestException:
            if attempt == 0:
                time.sleep(1)
                continue
            return None, {}
        if res.status_code == 429 and attempt == 0:
            wait_sec = min(_header_int(res.headers, "X-Ttl", 5) + 1, 65)
            time.sleep(wait_sec)
            continue
        if res.status_code == 200:
            try:
                row = res.json()
            except ValueError:
                return None, {}
            if isinstance(row, dict):
                if row.get("status") == "success":
                    row.setdefault("query", ip)
                return row, res.headers
        break
    return None, {}


def _clean_geo_str(val, max_len: int = 120):
    if not isinstance(val, str):
        return None
    cleaned = re.sub(r"[\x00-\x1f\x7f<>|`]+", " ", val).strip()
    if not cleaned:
        return None
    return cleaned[:max_len]


def _clean_geo_float(val, lo: float, hi: float):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    if not (lo <= f <= hi):
        return None
    return f


def _clean_geo_offset(val):
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if not (-50400 <= val <= 50400):
        return None
    return val


def _normalize_ipwhois_payload(ip: str, data: dict) -> dict | None:
    if not isinstance(data, dict) or data.get("success") is not True:
        return None
    conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    tz = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
    asn_num = conn.get("asn")
    org_val = conn.get("org")
    isp_val = conn.get("isp") or org_val
    as_str = f"AS{asn_num} {org_val}".strip() if asn_num else None
    conn_type = str(conn.get("type") or "").strip().lower()
    return {
        "status": "success",
        "query": ip,
        "country": data.get("country"),
        "countryCode": data.get("country_code"),
        "continent": data.get("continent"),
        "continentCode": data.get("continent_code"),
        "region": data.get("region_code"),
        "regionName": data.get("region"),
        "city": data.get("city"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tz.get("id"),
        "offset": tz.get("offset"),
        "isp": isp_val,
        "org": org_val,
        "as": as_str,
        "asname": org_val,
        "mobile": (conn_type in {"mobile", "cellular"}) if conn_type else None,
        "proxy": (conn_type in {"vpn", "proxy", "tor"}) if conn_type else None,
        "hosting": (conn_type == "hosting") if conn_type else None,
        "_geo_source": "ipwho.is",
    }


def _normalize_freeipapi_payload(ip: str, data: dict) -> dict | None:
    if not isinstance(data, dict) or not data.get("countryCode"):
        return None
    tzs = data.get("timeZones") if isinstance(data.get("timeZones"), list) else []
    asn_num = data.get("asn")
    asn_org = data.get("asnOrganization")
    as_str = f"AS{asn_num} {asn_org}".strip() if asn_num else None
    is_proxy = data.get("isProxy") if isinstance(data.get("isProxy"), bool) else None
    return {
        "status": "success",
        "query": ip,
        "country": data.get("countryName"),
        "countryCode": data.get("countryCode"),
        "continent": data.get("continent"),
        "continentCode": data.get("continentCode"),
        "region": data.get("regionCode"),
        "regionName": data.get("regionName"),
        "city": data.get("cityName"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "timezone": tzs[0] if tzs and isinstance(tzs[0], str) else None,
        "offset": None,
        "isp": asn_org,
        "org": asn_org,
        "as": as_str,
        "asname": asn_org,
        "mobile": None,
        "proxy": is_proxy,
        "hosting": None,
        "_geo_source": "freeipapi.com",
    }


def fetch_https_geo_single(ip: str, state: dict | None = None) -> dict | None:
    """Resolve GeoIP over encrypted HTTPS (ipwho.is primary -> freeipapi.com fallback)."""
    if not is_public_ipv4(ip):
        return None

    skip_primary = False
    state_lock = state.get("lock") if isinstance(state, dict) else None
    if isinstance(state, dict):
        if state_lock:
            with state_lock:
                skip_primary = bool(state.get("primary_exhausted"))
        else:
            skip_primary = bool(state.get("primary_exhausted"))

    def _mark_primary_exhausted() -> None:
        if not isinstance(state, dict):
            return
        if state_lock:
            with state_lock:
                state["primary_exhausted"] = True
        else:
            state["primary_exhausted"] = True

    primary_url = GEO_HTTPS_PRIMARY_URL.format(ip=quote(ip, safe=""))
    if not skip_primary and primary_url.startswith("https://"):
        try:
            res = requests.get(primary_url, headers=HEADERS, timeout=(5, 10))
            if res.status_code == 429:
                _mark_primary_exhausted()
            elif res.status_code == 200:
                payload = res.json()
                normalized = _normalize_ipwhois_payload(ip, payload)
                if normalized:
                    return normalized
                if (
                    isinstance(payload, dict)
                    and payload.get("success") is False
                    and "limit" in str(payload.get("message") or "").lower()
                ):
                    _mark_primary_exhausted()
        except (requests.RequestException, ValueError):
            pass

    fallback_url = GEO_HTTPS_FALLBACK_URL.format(ip=quote(ip, safe=""))
    if fallback_url.startswith("https://"):
        for attempt in range(2):
            try:
                res = requests.get(fallback_url, headers=HEADERS, timeout=(5, 10))
                if res.status_code == 429 and attempt == 0:
                    time.sleep(2)
                    continue
                if res.status_code == 200:
                    normalized = _normalize_freeipapi_payload(ip, res.json())
                    if normalized:
                        return normalized
                break
            except (requests.RequestException, ValueError):
                break

    return None


def apply_geo(server: dict, geo: dict) -> None:
    """Copy a validated GeoIP row onto a server record. Missing/invalid values stay None."""
    cc = normalize_country_code(geo.get("countryCode", ""))
    if cc == "XX":
        cc = normalize_country_code(server.get("country_code", ""))
    continent_code = _clean_geo_str(geo.get("continentCode"), 4)
    if not continent_code or len(continent_code) != 2 or not continent_code.isalpha():
        continent_code = server.get("continent_code", "XX")
    else:
        continent_code = continent_code.upper()
    server["country"] = _clean_geo_str(geo.get("country"), 80) or server.get("country") or "Unknown"
    server["country_code"] = cc
    server["continent"] = _clean_geo_str(geo.get("continent"), 40) or server.get("continent", "Unknown")
    server["continent_code"] = continent_code
    server["flag_emoji"] = country_code_to_emoji(cc)
    server["flag_url"] = country_code_to_flag_url(cc)
    server["region"] = _clean_geo_str(geo.get("region"), 32)
    server["region_name"] = _clean_geo_str(geo.get("regionName"), 80)
    server["city"] = _clean_geo_str(geo.get("city"), 80)
    server["latitude"] = _clean_geo_float(geo.get("lat"), -90.0, 90.0)
    server["longitude"] = _clean_geo_float(geo.get("lon"), -180.0, 180.0)
    server["timezone"] = _clean_geo_str(geo.get("timezone"), 64)
    server["utc_offset_seconds"] = _clean_geo_offset(geo.get("offset"))
    server["isp"] = _clean_geo_str(geo.get("isp"), 120) or "Unknown"
    server["org"] = _clean_geo_str(geo.get("org"), 120)
    server["asn"] = _clean_geo_str(geo.get("as"), 120)
    server["as_name"] = _clean_geo_str(geo.get("asname"), 120)
    server["mobile"] = geo.get("mobile") if isinstance(geo.get("mobile"), bool) else None
    server["proxy"] = geo.get("proxy") if isinstance(geo.get("proxy"), bool) else None
    server["hosting"] = geo.get("hosting") if isinstance(geo.get("hosting"), bool) else None
    server["geo_ok"] = True
    server["geo_source"] = _clean_geo_str(geo.get("_geo_source"), 40) or "ip-api.com"


def _prune_geo_cache(cache: dict, now_unix: int) -> dict:
    if not isinstance(cache, dict):
        return {}
    valid = []
    for ip, entry in cache.items():
        if not isinstance(ip, str) or not isinstance(entry, dict):
            continue
        ts = int(entry.get("ts", 0) or 0)
        row = entry.get("row")
        if ts > 0 and (now_unix - ts) <= GEO_CACHE_TTL_SECONDS and isinstance(row, dict):
            valid.append((ts, ip, {"ts": ts, "row": row}))
    valid.sort(key=lambda item: item[0], reverse=True)
    return {ip: payload for _, ip, payload in valid[:max(1, GEO_CACHE_MAX_ENTRIES)]}


def enrich_with_geoip(
    servers: list,
    geo_cache: dict | None = None,
    now_unix: int | None = None,
    provider: str | None = None,
) -> dict:
    """Enrich servers with GeoIP metadata (7-day cache -> ip-api batch/single -> encrypted HTTPS fallback)."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    active_provider = (provider or GEO_PROVIDER or "ip-api").strip().lower()
    next_cache = _prune_geo_cache(geo_cache or {}, now)

    uncached_servers = []
    cache_hits = 0
    for server in servers:
        cached = next_cache.get(server["ip"])
        if cached and isinstance(cached.get("row"), dict):
            apply_geo(server, cached["row"])
            cache_hits += 1
        else:
            uncached_servers.append(server)

    if not uncached_servers:
        print(f"GeoIP done: {len(servers)}/{len(servers)} resolved ({cache_hits} from cache).")
        return next_cache

    geo_state = {"lock": threading.Lock(), "primary_exhausted": False}

    def _resolve_via_ipapi_single(target_servers: list) -> int:
        unique_ips = sorted({s["ip"] for s in target_servers})
        resolved_by_ip = {}
        last_single = 0.0
        consecutive_failures = 0
        for ip in unique_ips:
            gap = GEO_SINGLE_MIN_INTERVAL - (time.monotonic() - last_single)
            if last_single and gap > 0:
                time.sleep(gap)
            geo, headers = fetch_ipapi_single(ip)
            last_single = time.monotonic()
            if geo and geo.get("status") == "success":
                resolved_by_ip[ip] = geo
                next_cache[ip] = {"ts": now, "row": geo}
                consecutive_failures = 0
            else:
                consecutive_failures += 1
                if consecutive_failures >= 2:
                    print(
                        f"GeoIP ip-api.com single-IP endpoint failed {consecutive_failures} consecutive times; "
                        "aborting single-IP fallback to cascade directly to encrypted HTTPS."
                    )
                    break
            if headers and _header_int(headers, "X-Rl", 1) <= 0:
                time.sleep(min(_header_int(headers, "X-Ttl", 5) + 1, 65))

        misses = 0
        for server in target_servers:
            geo = resolved_by_ip.get(server["ip"])
            if geo:
                apply_geo(server, geo)
            else:
                misses += 1
                print(f"GeoIP miss for {server['ip']}: secondary ip-api.com single-IP lookup failed")
        return misses

    def _resolve_via_https(target_servers: list) -> int:
        unique_ips = sorted({s["ip"] for s in target_servers})
        resolved_by_ip = {}
        workers = max(1, min(GEO_HTTPS_WORKERS, len(unique_ips)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for ip, geo in zip(
                unique_ips,
                executor.map(lambda target_ip: fetch_https_geo_single(target_ip, geo_state), unique_ips),
            ):
                if geo and geo.get("status") == "success":
                    resolved_by_ip[ip] = geo
                    next_cache[ip] = {"ts": now, "row": geo}

        misses = 0
        for server in target_servers:
            geo = resolved_by_ip.get(server["ip"])
            if geo:
                apply_geo(server, geo)
            else:
                misses += 1
                print(f"GeoIP miss for {server['ip']}: HTTPS lookup returned no valid record")
        return misses

    failed = 0
    if active_provider == "ip-api":
        servers_by_ip: dict[str, list[dict]] = {}
        for server in uncached_servers:
            servers_by_ip.setdefault(server["ip"], []).append(server)
        unique_ips = sorted(servers_by_ip.keys())

        last_request = 0.0
        for i in range(0, len(unique_ips), GEO_BATCH_SIZE):
            ip_batch = unique_ips[i:i + GEO_BATCH_SIZE]
            payload = [{"query": ip, "fields": GEO_FIELDS} for ip in ip_batch]

            gap = GEO_MIN_INTERVAL - (time.monotonic() - last_request)
            if last_request and gap > 0:
                time.sleep(gap)
            rows, headers = post_geo_batch(payload)
            last_request = time.monotonic()

            if rows is None:
                batch_servers = [srv for ip in ip_batch for srv in servers_by_ip[ip]]
                print(
                    f"GeoIP batch {i // GEO_BATCH_SIZE + 1} failed; falling back to secondary "
                    f"ip-api.com single-IP endpoint for {len(batch_servers)} servers ({len(ip_batch)} unique IPs)."
                )
                failed += _resolve_via_ipapi_single(batch_servers)
                continue

            by_query = {row.get("query"): row for row in rows if isinstance(row, dict)}
            for ip in ip_batch:
                geo = by_query.get(ip)
                targets = servers_by_ip[ip]
                if geo and geo.get("status") == "success":
                    next_cache[ip] = {"ts": now, "row": geo}
                    for server in targets:
                        apply_geo(server, geo)
                else:
                    failed += len(targets)
                    reason = (geo or {}).get("message", "no row returned")
                    print(f"GeoIP miss for {ip}: {reason}")

            if _header_int(headers, "X-Rl", 1) <= 0:
                time.sleep(min(_header_int(headers, "X-Ttl", 5) + 1, 65))

        still_unresolved = [
            srv for srv in uncached_servers
            if not srv.get("geo_ok") and is_public_ipv4(srv.get("ip", ""))
        ]
        if still_unresolved:
            print(
                f"GeoIP ip-api left {len(still_unresolved)} public IP server(s) unresolved; "
                "cascading to encrypted HTTPS fallback."
            )
            _resolve_via_https(still_unresolved)
            failed = sum(1 for srv in uncached_servers if not srv.get("geo_ok"))
    else:
        failed += _resolve_via_https(uncached_servers)

    next_cache = _prune_geo_cache(next_cache, now)
    print(
        f"GeoIP done ({active_provider}): {len(servers) - failed}/{len(servers)} resolved "
        f"({cache_hits} cached, {len(uncached_servers) - failed} fetched)."
    )
    return next_cache
