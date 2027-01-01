import assert from "node:assert/strict";
import test from "node:test";

import worker, {
  formatCountries,
  formatStatusReport,
  formatTopServers,
  handleScheduledEvent,
  handleTelegramCommand,
  runAutoHealCheck,
} from "../src/index.js";

const SAMPLE_META = {
  last_updated_unix: Math.floor(Date.now() / 1000) - 300,
  total_servers: 2,
  servers: [
    {
      id: "1_1_1_1_443_tcp",
      country: "Japan",
      country_code: "JP",
      flag_emoji: "🇯🇵",
      protocol: "tcp",
      ping_ms: 45,
      score: 90,
      e2e_verified: true,
      source: "VPNGate",
    },
    {
      id: "riseup_2_2_2_2_53_udp",
      country: "France",
      country_code: "FR",
      flag_emoji: "🇫🇷",
      protocol: "udp",
      ping_ms: 60,
      score: 82,
      e2e_verified: false,
      source: "riseup",
    },
  ],
};

test("formatStatusReport, formatTopServers, and formatCountries summarize live metadata", () => {
  const status = formatStatusReport(
    SAMPLE_META,
    [{ status: "completed", conclusion: "success" }],
    [{ status: "completed", conclusion: "success" }]
  );
  assert.match(status, /Total Live Servers: 2 \(2 countries\)/);
  assert.match(status, /VPNGate=1, RiseupVPN=1, CoopVPN=0, AutoOVPN=0, VPNBook=0, VPNGateServer=0/);
  assert.match(status, /TCP=1, UDP=1/);
  assert.match(status, /E2E Verified: 1\/2/);

  const top = formatTopServers(SAMPLE_META, 5);
  assert.match(top, /Japan \(TCP\) \| 45ms \| score 90 \| \[E2E\]/);

  const countries = formatCountries(SAMPLE_META);
  assert.match(countries, /Japan: 1/);
  assert.match(countries, /France: 1/);
});

test("handleTelegramCommand /update and /prune dispatch GitHub workflows", async () => {
  const calls = [];
  const fakeFetch = async (url, opts) => {
    calls.push({ url, method: opts.method });
    return new Response(null, { status: 204 });
  };
  const env = { GITHUB_PAT: "ghp_test", GITHUB_REPOSITORY: "UrRaihanX/OneVpnServer", GITHUB_REF: "main" };

  const r1 = await handleTelegramCommand("/update", env, fakeFetch);
  assert.match(r1, /Triggered full Update/);
  const r2 = await handleTelegramCommand("/prune", env, fakeFetch);
  assert.match(r2, /Triggered fast Prune/);
  assert.equal(calls.length, 2);
  assert.match(calls[0].url, /workflows\/update\.yml\/dispatches/);
  assert.match(calls[1].url, /workflows\/prune-dead-servers\.yml\/dispatches/);
});

test("runAutoHealCheck triggers update.yml and alerts Telegram when data is stale", async () => {
  const staleMeta = { ...SAMPLE_META, last_updated_unix: Math.floor(Date.now() / 1000) - 4000 };
  const calls = [];
  const fakeFetch = async (url, opts) => {
    calls.push(url);
    if (url.includes("raw.githubusercontent.com")) {
      return new Response(JSON.stringify(staleMeta), { status: 200 });
    }
    if (url.includes("/runs")) {
      return new Response(JSON.stringify({ workflow_runs: [{ status: "completed", conclusion: "success" }] }), { status: 200 });
    }
    if (url.includes("/dispatches")) {
      return new Response(null, { status: 204 });
    }
    if (url.includes("api.telegram.org")) {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    throw new Error("unexpected URL " + url);
  };
  const env = {
    GITHUB_PAT: "ghp_test",
    TELEGRAM_BOT_TOKEN: "tok",
    TELEGRAM_CHAT_ID: "123",
    STALE_AUTO_HEAL_MINUTES: "45",
  };
  const res = await runAutoHealCheck(env, Date.now(), fakeFetch);
  assert.equal(res.action, "stale_heal_triggered");
  assert.ok(calls.some(u => u.includes("/runs?branch=main&per_page=")));
  assert.ok(calls.some(u => u.includes("update.yml/dispatches")));
  assert.ok(calls.some(u => u.includes("api.telegram.org")));
});

test("handleScheduledEvent dispatches update on */30 and prune on */5 when healthy", async () => {
  const dispatched = [];
  const nonOverlapNowMs = Date.UTC(2026, 11, 24, 12, 5, 0);
  const freshMeta = { ...SAMPLE_META, last_updated_unix: Math.floor(nonOverlapNowMs / 1000) - 300 };
  const fakeFetch = async (url) => {
    if (url.includes("raw.githubusercontent.com")) {
      return new Response(JSON.stringify(freshMeta), { status: 200 });
    }
    if (url.includes("/runs")) {
      return new Response(JSON.stringify({ workflow_runs: [{ status: "completed", conclusion: "success" }] }), { status: 200 });
    }
    if (url.includes("/dispatches")) {
      dispatched.push(url);
      return new Response(null, { status: 204 });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const env = { GITHUB_PAT: "ghp_test", STALE_AUTO_HEAL_MINUTES: "45" };

  const r30 = await handleScheduledEvent("*/30 * * * *", env, fakeFetch, nonOverlapNowMs);
  assert.equal(r30.action, "dispatch_update");
  const r5 = await handleScheduledEvent("*/5 * * * *", env, fakeFetch, nonOverlapNowMs);
  assert.equal(r5.action, "dispatch_prune");
  assert.equal(dispatched.length, 2);

  // At :00 and :30, */5 should skip because */30 already dispatches update.yml.
  const overlapNowMs = Date.UTC(2026, 11, 24, 12, 30, 0);
  const rSkip = await handleScheduledEvent("*/5 * * * *", env, fakeFetch, overlapNowMs);
  assert.equal(rSkip.action, "skipped_overlap_with_update");
  assert.equal(dispatched.length, 2);
});

test("fetch handler rejects unauthorized Telegram webhook requests with 401", async () => {
  const req = new Request("https://onevpn-ops.cloudsyncbot.workers.dev/telegram", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Telegram-Bot-Api-Secret-Token": "wrong" },
    body: JSON.stringify({ message: { chat: { id: 123 }, text: "/status" } }),
  });
  const res = await worker.fetch(req, { TELEGRAM_WEBHOOK_SECRET: "expected-secret", TELEGRAM_CHAT_ID: "123" }, { waitUntil() {} });
  assert.equal(res.status, 401);
});

test("runAutoHealCheck enforces cooldown so persistent fail-closed outages do not spam every 5 minutes", async () => {
  const nowMs = Date.UTC(2026, 11, 25, 12, 50, 0);
  const staleMeta = { ...SAMPLE_META, last_updated_unix: Math.floor(nowMs / 1000) - 3600 };
  const recentFailIso = new Date(nowMs - 4 * 60 * 1000).toISOString();
  const prevFailIso = new Date(nowMs - 14 * 60 * 1000).toISOString();
  const calls = [];
  const fakeFetch = async (url) => {
    calls.push(url);
    if (url.includes("raw.githubusercontent.com")) {
      return new Response(JSON.stringify(staleMeta), { status: 200 });
    }
    if (url.includes("/runs")) {
      return new Response(
        JSON.stringify({
          workflow_runs: [
            { id: 2, status: "completed", conclusion: "failure", updated_at: recentFailIso, html_url: "https://example/2" },
            { id: 1, status: "completed", conclusion: "failure", updated_at: prevFailIso, html_url: "https://example/1" },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.includes("/dispatches") || url.includes("api.telegram.org")) {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    throw new Error("unexpected URL " + url);
  };
  const env = {
    GITHUB_PAT: "ghp_test",
    TELEGRAM_BOT_TOKEN: "tok",
    TELEGRAM_CHAT_ID: "123",
    STALE_AUTO_HEAL_MINUTES: "45",
  };
  const res = await runAutoHealCheck(env, nowMs, fakeFetch);
  assert.equal(res.action, "cooldown");
  assert.equal(calls.some(u => u.includes("/dispatches")), false);
  assert.equal(calls.some(u => u.includes("api.telegram.org")), false);
});

test("handleScheduledEvent skips duplicate dispatch when update or prune is already in_progress", async () => {
  const dispatched = [];
  const nowMs = Date.UTC(2026, 11, 25, 12, 5, 0);
  const freshMeta = { ...SAMPLE_META, last_updated_unix: Math.floor(nowMs / 1000) - 120 };
  const fakeFetch = async (url) => {
    if (url.includes("raw.githubusercontent.com")) {
      return new Response(JSON.stringify(freshMeta), { status: 200 });
    }
    if (url.includes("update.yml/runs")) {
      return new Response(JSON.stringify({ workflow_runs: [{ id: 10, status: "in_progress" }] }), { status: 200 });
    }
    if (url.includes("/dispatches")) {
      dispatched.push(url);
      return new Response(null, { status: 204 });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const env = { GITHUB_PAT: "ghp_test", STALE_AUTO_HEAL_MINUTES: "45" };
  const r30 = await handleScheduledEvent("*/30 * * * *", env, fakeFetch, nowMs);
  assert.equal(r30.action, "busy");
  assert.equal(dispatched.length, 0);
});

test("fetch handler returns 400 on malformed JSON instead of 500", async () => {
  const req = new Request("https://onevpn-ops.cloudsyncbot.workers.dev/telegram", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Telegram-Bot-Api-Secret-Token": "expected-secret" },
    body: "{not-valid-json",
  });
  const res = await worker.fetch(req, { TELEGRAM_WEBHOOK_SECRET: "expected-secret", TELEGRAM_CHAT_ID: "123" }, { waitUntil() {} });
  assert.equal(res.status, 400);
});

