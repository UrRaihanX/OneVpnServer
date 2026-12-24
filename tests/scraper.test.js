"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const scraper = require("../scraper.js");

const SAMPLE_TUN_OVPN = [
  "client",
  "dev tun",
  "proto udp",
  "remote 93.184.216.34 1194",
  "<ca>",
  "-----BEGIN CERTIFICATE-----",
  "AAAA",
  "-----END CERTIFICATE-----",
  "</ca>",
].join("\n");

test("toProfile accepts valid TUN config and rejects TAP or oversized config", () => {
  const valid = scraper.toProfile("\uFEFF" + SAMPLE_TUN_OVPN, "PublicVPNList", {
    country: "Germany",
    country_code: "de",
  });
  assert.ok(valid);
  assert.equal(valid.country, "Germany");
  assert.equal(valid.country_code, "DE");
  assert.equal(valid.source, "PublicVPNList");

  const tap = scraper.toProfile("client\ndev tap\nremote 93.184.216.34 1194\n", "IPSpeed");
  assert.equal(tap, null);

  const oversized = scraper.toProfile(
    SAMPLE_TUN_OVPN + "\n#" + "A".repeat(scraper.MAX_OVPN_BYTES + 10),
    "IPSpeed"
  );
  assert.equal(oversized, null);
});

test("isSafeHttpsUrl blocks HTTP, private/loopback IPs, and cross-origin hosts", () => {
  assert.equal(scraper.isSafeHttpsUrl("https://ipspeed.info/ovpn/us1.ovpn", scraper.IPSPEED_ALLOWED_HOSTS), true);
  assert.equal(scraper.isSafeHttpsUrl("http://ipspeed.info/ovpn/us1.ovpn", scraper.IPSPEED_ALLOWED_HOSTS), false);
  assert.equal(scraper.isSafeHttpsUrl("https://evil.example/us1.ovpn", scraper.IPSPEED_ALLOWED_HOSTS), false);
  assert.equal(scraper.isSafeHttpsUrl("https://127.0.0.1/feed.json"), false);
  assert.equal(scraper.isSafeHttpsUrl("https://169.254.169.254/latest/meta-data"), false);
  assert.equal(scraper.isSafeHttpsUrl("https://localhost/feed.json"), false);
  assert.equal(scraper.isSafeHttpsUrl("javascript:alert(1)"), false);
});

test("extractIpspeedLinks prioritizes direct .ovpn URLs ahead of generic detail links", () => {
  const html = `
    <html><body>
      <a href="/download-client.php">Download Client</a>
      <a href="https://evil.example/malicious.ovpn">External OVPN</a>
      <a href="/server-profile-1.php">View Profile 1</a>
      <a href="/files/jp-tokyo.ovpn">JP</a>
      <a href="/files/us-ny.ovpn?dl=1">US</a>
    </body></html>
  `;
  const links = scraper.extractIpspeedLinks(html, "https://ipspeed.info/free-openvpn.php");
  assert.deepEqual(links.slice(0, 2), [
    "https://ipspeed.info/files/jp-tokyo.ovpn",
    "https://ipspeed.info/files/us-ny.ovpn?dl=1",
  ]);
  assert.equal(links.some(u => u.includes("evil.example")), false);
});

test("fetchConfig follows detail-page .ovpn links (regression for double-escaped regex)", async () => {
  const detailHtml = `
    <!doctype html>
    <html><body>
      <a href="/ovpn/de-1194.ovpn">Server File</a>
    </body></html>
  `;
  const calls = [];
  const fakeClient = {
    async get(url) {
      calls.push(url);
      if (url.endsWith("detail.php")) {
        return { data: detailHtml, headers: { "content-type": "text/html" } };
      }
      if (url.endsWith("de-1194.ovpn")) {
        return { data: SAMPLE_TUN_OVPN, headers: { "content-type": "text/plain" } };
      }
      throw new Error("unexpected URL");
    },
  };

  const item = await scraper.fetchConfig("https://ipspeed.info/detail.php", "IPSpeed", {
    client: fakeClient,
    allowedHosts: scraper.IPSPEED_ALLOWED_HOSTS,
  });
  assert.ok(item);
  assert.equal(item.source, "IPSpeed");
  assert.deepEqual(calls, [
    "https://ipspeed.info/detail.php",
    "https://ipspeed.info/ovpn/de-1194.ovpn",
  ]);
});

test("scrapeIpspeed reports HTTP 403 Cloudflare challenge cleanly without bypassing", async () => {
  const cfError = new Error("Request failed with status code 403");
  cfError.response = { status: 403, headers: { "cf-mitigated": "challenge" } };
  const fakeClient = {
    async get() {
      throw cfError;
    },
  };

  const profiles = await scraper.scrapeIpspeed({
    client: fakeClient,
    pages: ["https://ipspeed.info/free-openvpn.php"],
    intervalMs: 0,
  });
  assert.deepEqual(profiles, []);
  assert.equal(scraper.formatErrorStatus(cfError), "HTTP 403 (Cloudflare challenge)");
});

test("approvedFeed handles null/invalid payloads safely and parses authorized feeds", async () => {
  const nullClient = { async get() { return { data: null, headers: {} }; } };
  const emptyRes = await scraper.approvedFeed(
    "PublicVPNList",
    "PUBLICVPNLIST_API_URL",
    "PUBLICVPNLIST_API_KEY",
    "PUBLICVPNLIST_MIRROR_AUTHORIZED",
    {
      client: nullClient,
      env: {
        PUBLICVPNLIST_MIRROR_AUTHORIZED: "true",
        PUBLICVPNLIST_API_URL: "https://feed.example.org/profiles.json",
      },
    }
  );
  assert.deepEqual(emptyRes, []);

  const okClient = {
    async get(url, opts) {
      assert.equal(opts.headers.Authorization, "Bearer secret-token");
      return {
        data: {
          profiles: [
            { ovpn: SAMPLE_TUN_OVPN, country: "Japan", country_code: "JP" },
            { url: "::::bad-url::::" },
          ],
        },
        headers: { "content-type": "application/json" },
      };
    },
  };
  const validRes = await scraper.approvedFeed(
    "PublicVPNList",
    "PUBLICVPNLIST_API_URL",
    "PUBLICVPNLIST_API_KEY",
    "PUBLICVPNLIST_MIRROR_AUTHORIZED",
    {
      client: okClient,
      env: {
        PUBLICVPNLIST_MIRROR_AUTHORIZED: "true",
        PUBLICVPNLIST_API_URL: "https://feed.example.org/profiles.json",
        PUBLICVPNLIST_API_KEY: "secret-token",
      },
    }
  );
  assert.equal(validRes.length, 1);
  assert.equal(validRes[0].country, "Japan");
  assert.equal(validRes[0].country_code, "JP");
});

test("parseMaxProfiles handles NaN and bounds safely", () => {
  assert.equal(scraper.parseMaxProfiles("invalid"), 6);
  assert.equal(scraper.parseMaxProfiles("0"), 6);
  assert.equal(scraper.parseMaxProfiles("99"), 6);
  assert.equal(scraper.parseMaxProfiles("3"), 3);
});

test("main writes JSON candidate array to configured output file", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "onevpn-node-test-"));
  const outFile = path.join(tmpDir, "candidates.json");
  try {
    const fakeClient = {
      async get() {
        const err = new Error("403");
        err.response = { status: 403, headers: { "cf-mitigated": "challenge" } };
        throw err;
      },
    };
    const out = await scraper.main({
      client: fakeClient,
      outputFile: outFile,
      pages: ["https://ipspeed.info/free-openvpn.php"],
      env: {},
    });
    assert.deepEqual(out, []);
    assert.deepEqual(JSON.parse(fs.readFileSync(outFile, "utf8")), []);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
