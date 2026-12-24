"use strict";

const axios = require("axios");
const cheerio = require("cheerio");
const fs = require("fs");
const net = require("net");

const MAX_OVPN_BYTES = 256 * 1024;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const DEFAULT_INTERVAL_MS = 10000;
const IPSPEED_ALLOWED_HOSTS = new Set(["ipspeed.info", "www.ipspeed.info"]);

function parseMaxProfiles(rawValue, fallback = 6, cap = 6) {
  if (rawValue === undefined || rawValue === null || String(rawValue).trim() === "") {
    return fallback;
  }
  const parsed = Number.parseInt(String(rawValue).trim(), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.min(parsed, cap);
}

function isNonPublicIpv4(host) {
  const parts = host.split(".").map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isSafeHttpsUrl(rawUrl, allowedHosts = null) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return false;
  }
  const ipVersion = net.isIP(host);
  if (ipVersion === 4 && isNonPublicIpv4(host)) return false;
  if (ipVersion === 6) return false;
  if (allowedHosts && !allowedHosts.has(host)) return false;
  return true;
}

function toProfile(body, source, meta = {}) {
  if (typeof body !== "string" && !Buffer.isBuffer(body)) return null;
  const text = String(body).replace(/^\uFEFF/, "");
  if (!text || Buffer.byteLength(text, "utf8") > MAX_OVPN_BYTES) return null;
  if (!/^\s*remote\s+[^\s#;]+\s+\d+/im.test(text)) return null;
  if (/^\s*dev(?:-type)?\s+tap\b/im.test(text)) return null;
  if (!/^\s*dev(?:-type)?\s+tun\d*\b/im.test(text)) return null;

  const country = typeof meta.country === "string" && meta.country.trim()
    ? meta.country.trim().slice(0, 80)
    : "Unknown";
  const rawCc = typeof meta.country_code === "string" ? meta.country_code.trim().toUpperCase() : "";
  const countryCode = /^[A-Z]{2}$/.test(rawCc) ? rawCc : "XX";

  return {
    ovpn_text: text,
    country,
    country_code: countryCode,
    source: String(source || "unknown"),
  };
}

function createRateLimiter(intervalMs, sleepFn = ms => new Promise(resolve => setTimeout(resolve, ms))) {
  let previous = 0;
  return async function throttle() {
    const now = Date.now();
    const wait = intervalMs - (now - previous);
    if (previous > 0 && wait > 0) {
      await sleepFn(wait);
    }
    previous = Date.now();
  };
}

function formatErrorStatus(error) {
  if (error && error.response) {
    const status = error.response.status;
    const cfMitigated = error.response.headers && error.response.headers["cf-mitigated"];
    if (cfMitigated === "challenge") {
      return `HTTP ${status} (Cloudflare challenge)`;
    }
    return `HTTP ${status}`;
  }
  return (error && error.code) || "request-error";
}

function extractIpspeedLinks(html, pageUrl) {
  const htmlStr = String(html || "");
  if (!htmlStr || Buffer.byteLength(htmlStr, "utf8") > MAX_HTML_BYTES) {
    return [];
  }
  const $ = cheerio.load(htmlStr);
  const directOvpn = new Set();
  const detailLinks = new Set();

  $("a[href], [data-href], [data-url], [data-download-url]").each((_, node) => {
    const el = $(node);
    const textLabel = el.text().toLowerCase();
    for (const attr of ["href", "data-href", "data-url", "data-download-url"]) {
      const value = el.attr(attr);
      if (!value) continue;
      let absolute;
      try {
        absolute = new URL(value, pageUrl).href;
      } catch (_) {
        continue;
      }
      if (!isSafeHttpsUrl(absolute, IPSPEED_ALLOWED_HOSTS)) continue;
      if (/\.ovpn(?:$|[?#])/i.test(absolute)) {
        directOvpn.add(absolute);
      } else if (/(download|config|profile)/i.test(`${textLabel} ${absolute}`)) {
        detailLinks.add(absolute);
      }
    }
  });

  return [...directOvpn, ...Array.from(detailLinks).filter(u => !directOvpn.has(u))];
}

async function fetchConfig(url, source, options = {}) {
  const httpClient = options.client || defaultClient;
  const allowedHosts = options.allowedHosts || null;
  const throttle = options.throttle || (async () => {});
  const meta = options.meta || {};

  if (!isSafeHttpsUrl(url, allowedHosts)) {
    return null;
  }

  try {
    await throttle();
    const response = await httpClient.get(url, { responseType: "text" });
    const direct = toProfile(response.data, source, meta);
    if (direct) return direct;

    const rawBody = String(response.data || "");
    if (Buffer.byteLength(rawBody, "utf8") > MAX_HTML_BYTES) {
      return null;
    }
    const contentType = String((response.headers && response.headers["content-type"]) || "");
    if (!contentType.includes("html") && !/<(?:html|!doctype)/i.test(rawBody.slice(0, 500))) {
      return null;
    }

    const $ = cheerio.load(rawBody);
    const directLinks = new Set();
    const fallbackLinks = new Set();
    $("a[href]").each((_, node) => {
      const href = $(node).attr("href");
      const label = $(node).text().toLowerCase();
      if (!href) return;
      let resolved;
      try {
        resolved = new URL(href, url).href;
      } catch (_) {
        return;
      }
      if (!isSafeHttpsUrl(resolved, allowedHosts)) return;
      if (/\.ovpn(?:$|[?#])/i.test(resolved)) {
        directLinks.add(resolved);
      } else if (/(download|config|openvpn)/i.test(label)) {
        fallbackLinks.add(resolved);
      }
    });

    const orderedLinks = [...directLinks, ...Array.from(fallbackLinks).filter(u => !directLinks.has(u))];
    for (const link of orderedLinks.slice(0, 5)) {
      try {
        await throttle();
        const file = await httpClient.get(link, { responseType: "text" });
        const item = toProfile(file.data, source, meta);
        if (item) return item;
      } catch (_) {
        // Ignore broken detail sub-links and try the next candidate link.
      }
    }
    return null;
  } catch (error) {
    console.log(`${source}: download failed (${formatErrorStatus(error)})`);
    return null;
  }
}

async function scrapeIpspeed(options = {}) {
  const httpClient = options.client || defaultClient;
  const maxProfiles = options.maxProfiles !== undefined
    ? parseMaxProfiles(options.maxProfiles)
    : parseMaxProfiles(process.env.MAX_IPSPEED_PROFILES);
  const intervalMs = options.intervalMs !== undefined ? options.intervalMs : DEFAULT_INTERVAL_MS;
  const pages = options.pages || [
    "https://ipspeed.info/free-openvpn.php",
    "https://ipspeed.info/tr/free-openvpn.php",
    "https://ipspeed.info/es/free-openvpn.php",
  ];

  let html = null;
  let pageUrl = null;
  for (const url of pages) {
    try {
      const response = await httpClient.get(url, { responseType: "text" });
      html = response.data;
      pageUrl = url;
      break;
    } catch (error) {
      console.log(`IPSpeed: ${url} returned ${formatErrorStatus(error)}`);
    }
  }
  if (!html || !pageUrl) {
    console.log("IPSpeed: source unavailable to this runner; no access-control bypass attempted.");
    return [];
  }

  const candidateUrls = extractIpspeedLinks(html, pageUrl).slice(0, maxProfiles);
  const throttle = createRateLimiter(intervalMs, options.sleepFn);
  const results = [];

  for (const url of candidateUrls) {
    const item = await fetchConfig(url, "IPSpeed", {
      client: httpClient,
      allowedHosts: IPSPEED_ALLOWED_HOSTS,
      throttle,
    });
    if (item) results.push(item);
  }
  console.log(`IPSpeed: collected ${results.length} valid profiles.`);
  return results;
}

/*
 * Opt-in provider feeds require explicit written permission for automated
 * collection and republication. No CAPTCHA solving, HTML scraping, token
 * acquisition, or access-control/rate-limit evasion is implemented.
 * Feed JSON shape: [{ovpn|content|config|url|download_url, country?, country_code?}] or {profiles:[...]}.
 */
async function approvedFeed(name, urlName, keyName, approvalName, options = {}) {
  const env = options.env || process.env;
  const httpClient = options.client || defaultClient;

  if (env[approvalName] !== "true") {
    console.log(`${name}: disabled until provider permission for collection and republication is confirmed.`);
    return [];
  }
  const url = (env[urlName] || "").trim();
  if (!url) {
    console.log(`${name}: approved feed URL is not configured.`);
    return [];
  }
  if (!isSafeHttpsUrl(url)) {
    console.log(`${name}: approved feed URL must be a valid public HTTPS URL.`);
    return [];
  }

  const headers = {};
  if (env[keyName] && String(env[keyName]).trim()) {
    headers.Authorization = `Bearer ${String(env[keyName]).trim()}`;
  }

  try {
    const response = await httpClient.get(url, { headers, responseType: "json" });
    const data = response ? response.data : null;
    const rows = Array.isArray(data)
      ? data
      : (data && typeof data === "object" && Array.isArray(data.profiles) ? data.profiles : null);

    if (!Array.isArray(rows)) {
      console.log(`${name}: invalid feed schema.`);
      return [];
    }

    const feedHost = new URL(url).hostname.toLowerCase();
    const allowedHosts = new Set([feedHost]);
    const output = [];

    for (const row of rows.slice(0, 100)) {
      if (!row || typeof row !== "object") continue;
      const meta = { country: row.country, country_code: row.country_code || row.countryCode };
      const body = row.ovpn || row.content || row.config;
      if (!body && (row.url || row.download_url)) {
        let downloadUrl;
        try {
          downloadUrl = new URL(String(row.url || row.download_url), url).href;
        } catch (_) {
          continue;
        }
        const item = await fetchConfig(downloadUrl, name, {
          client: httpClient,
          allowedHosts,
          meta,
        });
        if (item) output.push(item);
      } else {
        const item = toProfile(body, name, meta);
        if (item) output.push(item);
      }
    }
    console.log(`${name}: collected ${output.length} profiles from approved feed.`);
    return output;
  } catch (error) {
    console.log(`${name}: feed request failed (${formatErrorStatus(error)})`);
    return [];
  }
}

const defaultClient = axios.create({
  timeout: 20000,
  maxRedirects: 5,
  maxContentLength: MAX_HTML_BYTES,
  maxBodyLength: MAX_HTML_BYTES,
  headers: {
    "User-Agent": "OneVPN-source-collector/1.0",
    Accept: "text/html,application/json,text/plain,*/*",
  },
});

async function main(options = {}) {
  const outputFile = options.outputFile || process.env.NODE_CANDIDATES_FILE || "node_candidates.json";
  const all = [];
  all.push(...(await scrapeIpspeed(options)));
  all.push(...(await approvedFeed(
    "PublicVPNList",
    "PUBLICVPNLIST_API_URL",
    "PUBLICVPNLIST_API_KEY",
    "PUBLICVPNLIST_MIRROR_AUTHORIZED",
    options
  )));
  all.push(...(await approvedFeed(
    "HuntVPN",
    "HUNTVPN_FEED_URL",
    "HUNTVPN_FEED_TOKEN",
    "HUNTVPN_MIRROR_AUTHORIZED",
    options
  )));
  fs.writeFileSync(outputFile, JSON.stringify(all), "utf8");
  console.log(`Node collector wrote ${all.length} candidates to ${outputFile}.`);
  return all;
}

if (require.main === module) {
  main().catch(error => {
    console.error(`Node collector failed: ${(error && error.code) || "unexpected-error"}`);
    process.exitCode = 1;
  });
}

module.exports = {
  IPSPEED_ALLOWED_HOSTS,
  MAX_OVPN_BYTES,
  approvedFeed,
  extractIpspeedLinks,
  fetchConfig,
  formatErrorStatus,
  isSafeHttpsUrl,
  main,
  parseMaxProfiles,
  scrapeIpspeed,
  toProfile,
};
