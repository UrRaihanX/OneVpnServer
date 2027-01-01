/**
 * OneVPN Ops Cloudflare Worker:
 * 1. Reliable Cron Triggers:
 *    - every 30 min: dispatch full update.yml pipeline
 *    - every 5 min:  dispatch fast prune-dead-servers.yml + run stale/failure auto-heal
 * 2. Interactive Telegram Bot Webhook (POST /telegram):
 *    - /status, /servers, /countries, /update, /prune, /heal, /help
 */

import { timingSafeEqual as nodeTimingSafeEqual } from "node:crypto";

const GITHUB_API = "https://api.github.com";

export async function timingSafeEqualStrings(a, b) {
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(String(a || ""))),
    crypto.subtle.digest("SHA-256", encoder.encode(String(b || ""))),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(hashA, hashB);
  }
  return nodeTimingSafeEqual(new Uint8Array(hashA), new Uint8Array(hashB));
}

function logInfo(event, fields = {}) {
  console.log(JSON.stringify({ level: "info", event, ...fields }));
}

function logError(event, fields = {}) {
  console.error(JSON.stringify({ level: "error", event, ...fields }));
}

function githubHeaders(token) {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "onevpn-ops-worker/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

export async function sendTelegram(env, text, fetchImpl = fetch) {
  const token = (env.TELEGRAM_BOT_TOKEN || "").trim();
  const chatId = String(env.TELEGRAM_CHAT_ID || "").trim();
  if (!token || !chatId) {
    logInfo("telegram_skipped_missing_secrets");
    return false;
  }
  try {
    const res = await fetchImpl(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text: String(text).slice(0, 4000),
        disable_web_page_preview: true,
      }),
    });
    if (!res.ok) {
      logError("telegram_send_failed", { status: res.status });
      return false;
    }
    return true;
  } catch (err) {
    logError("telegram_send_exception", { error: err instanceof Error ? err.name : "Error" });
    return false;
  }
}

export async function dispatchWorkflow(env, workflowFile, fetchImpl = fetch) {
  const repo = env.GITHUB_REPOSITORY || "UrRaihanX/OneVpnServer";
  const ref = env.GITHUB_REF || "main";
  const token = (env.GITHUB_PAT || "").trim();
  if (!token) {
    return { ok: false, status: 0, error: "GITHUB_PAT not configured" };
  }
  const url = `${GITHUB_API}/repos/${repo}/actions/workflows/${workflowFile}/dispatches`;
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { ...githubHeaders(token), "Content-Type": "application/json" },
      body: JSON.stringify({ ref }),
    });
    if (res.status === 204) {
      return { ok: true, status: 204 };
    }
    return { ok: false, status: res.status, error: `GitHub API returned HTTP ${res.status}` };
  } catch (err) {
    logError("github_dispatch_exception", {
      workflowFile,
      error: err instanceof Error ? err.name : "Error",
    });
    return { ok: false, status: 0, error: err instanceof Error ? err.message : "Network error" };
  }
}

export async function fetchLatestRuns(env, workflowFile, perPage = 3, fetchImpl = fetch) {
  const repo = env.GITHUB_REPOSITORY || "UrRaihanX/OneVpnServer";
  const branch = (env.GITHUB_REF || "main").trim() || "main";
  const token = (env.GITHUB_PAT || "").trim();
  const headers = token ? githubHeaders(token) : { Accept: "application/vnd.github+json", "User-Agent": "onevpn-ops-worker/1.0" };
  const url = `${GITHUB_API}/repos/${repo}/actions/workflows/${workflowFile}/runs?branch=${encodeURIComponent(branch)}&per_page=${perPage}`;
  try {
    const res = await fetchImpl(url, { headers });
    if (!res.ok) {
      return { ok: false, status: res.status, runs: [] };
    }
    const data = await res.json();
    return { ok: true, status: res.status, runs: Array.isArray(data.workflow_runs) ? data.workflow_runs : [] };
  } catch (err) {
    logError("github_runs_fetch_exception", {
      workflowFile,
      error: err instanceof Error ? err.name : "Error",
    });
    return { ok: false, status: 0, runs: [] };
  }
}

export async function fetchLiveMetadata(env, fetchImpl = fetch) {
  const repo = env.GITHUB_REPOSITORY || "UrRaihanX/OneVpnServer";
  const url = `https://raw.githubusercontent.com/${repo}/data/servers_meta.json?t=${Date.now()}`;
  try {
    const res = await fetchImpl(url, {
      headers: { "User-Agent": "onevpn-ops-worker/1.0", "Cache-Control": "no-cache" },
    });
    if (!res.ok) {
      return { ok: false, status: res.status, meta: null };
    }
    const meta = await res.json();
    return { ok: true, status: res.status, meta };
  } catch (err) {
    logError("live_metadata_fetch_exception", {
      error: err instanceof Error ? err.name : "Error",
    });
    return { ok: false, status: 0, meta: null };
  }
}

export function formatStatusReport(meta, updateRuns, pruneRuns, nowMs = Date.now()) {
  if (!meta || !Array.isArray(meta.servers)) {
    return "[OneVPN] Could not read live servers_meta.json from data branch.";
  }
  const servers = meta.servers;
  const total = servers.length;
  const vpngate = servers.filter(s => String(s.source || "").toLowerCase() === "vpngate").length;
  const riseup = servers.filter(s => String(s.source || "").toLowerCase() === "riseup").length;
  const coopvpn = servers.filter(s => String(s.source || "").toLowerCase() === "coopvpn").length;
  const autoovpn = servers.filter(s => String(s.source || "").toLowerCase() === "autoovpn").length;
  const vpnbook = servers.filter(s => String(s.source || "").toLowerCase() === "vpnbook").length;
  const vpngateserver = servers.filter(s => String(s.source || "").toLowerCase() === "vpngateserver").length;
  const tcp = servers.filter(s => String(s.protocol || "").toLowerCase() === "tcp").length;
  const udp = servers.filter(s => String(s.protocol || "").toLowerCase() === "udp").length;
  const verified = servers.filter(s => s.e2e_verified === true).length;
  const countries = new Set(servers.map(s => s.country_code || "XX")).size;

  const updatedUnix = Number(meta.last_updated_unix || 0);
  const ageMin = updatedUnix > 0 ? Math.max(0, Math.round((nowMs / 1000 - updatedUnix) / 60)) : -1;
  const ageStr = ageMin >= 0 ? `${ageMin} min ago` : "unknown";

  const prunedUnix = Number(meta.last_pruned_unix || 0);
  const prunedAgeStr = prunedUnix > 0 ? `${Math.max(0, Math.round((nowMs / 1000 - prunedUnix) / 60))} min ago` : null;

  const latestUpdate = updateRuns && updateRuns[0]
    ? `${updateRuns[0].status}/${updateRuns[0].conclusion || "running"}`
    : "unknown";
  const latestPrune = pruneRuns && pruneRuns[0]
    ? `${pruneRuns[0].status}/${pruneRuns[0].conclusion || "running"}`
    : "none yet";

  const lines = [
    "OneVPN Live Server Status",
    `Total Live Servers: ${total} (${countries} countries)`,
    `Sources: VPNGate=${vpngate}, RiseupVPN=${riseup}, CoopVPN=${coopvpn}, AutoOVPN=${autoovpn}, VPNBook=${vpnbook}, VPNGateServer=${vpngateserver}`,
    `Protocols: TCP=${tcp}, UDP=${udp}`,
    `E2E Verified: ${verified}/${total}`,
    `Data Age: ${ageStr}`,
  ];
  if (prunedAgeStr) {
    lines.push(`Last Pruned: ${prunedAgeStr}`);
  }
  lines.push(
    `Last Full Update: ${latestUpdate}`,
    `Last Live Prune: ${latestPrune}`,
  );
  return lines.join("\n");
}

export function formatTopServers(meta, limit = 10) {
  if (!meta || !Array.isArray(meta.servers) || meta.servers.length === 0) {
    return "No live servers available.";
  }
  const lines = ["Top Live Servers (by E2E & Score):"];
  for (const [idx, s] of meta.servers.slice(0, limit).entries()) {
    const badge = s.e2e_verified ? "[E2E]" : "[probe]";
    const proto = String(s.protocol || "").toUpperCase();
    lines.push(
      `${idx + 1}. ${s.flag_emoji || ""} ${s.country || "Unknown"} (${proto}) | ${s.ping_ms}ms | score ${s.score ?? "-"} | ${badge}`
    );
  }
  return lines.join("\n");
}

export function formatCountries(meta) {
  if (!meta || !Array.isArray(meta.servers) || meta.servers.length === 0) {
    return "No live servers available.";
  }
  const counts = new Map();
  const flags = new Map();
  for (const s of meta.servers) {
    const name = s.country || "Unknown";
    counts.set(name, (counts.get(name) || 0) + 1);
    if (s.flag_emoji && !flags.has(name)) flags.set(name, s.flag_emoji);
  }
  const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const lines = [`Countries (${sorted.length} total, ${meta.servers.length} servers):`];
  for (const [name, count] of sorted) {
    lines.push(`- ${flags.get(name) || ""} ${name}: ${count}`);
  }
  return lines.join("\n");
}

export async function runAutoHealCheck(env, nowMs = Date.now(), fetchImpl = fetch) {
  const staleLimitMin = Number(env.STALE_AUTO_HEAL_MINUTES || "45");
  const staleCooldownMin = Number(env.STALE_HEAL_COOLDOWN_MINUTES || "25");
  const [metaRes, updateRunsRes] = await Promise.all([
    fetchLiveMetadata(env, fetchImpl),
    fetchLatestRuns(env, "update.yml", 2, fetchImpl),
  ]);

  const runs = updateRunsRes.runs || [];
  const latestRun = runs[0] || null;
  const activeRun = runs.find(r => r.status === "in_progress" || r.status === "queued");

  if (activeRun) {
    return { action: "busy", detail: `Update workflow already ${activeRun.status} (#${activeRun.id}).` };
  }

  const updatedUnix = metaRes.ok && metaRes.meta ? Number(metaRes.meta.last_updated_unix || 0) : 0;
  const ageMin = updatedUnix > 0 ? Math.round((nowMs / 1000 - updatedUnix) / 60) : 9999;

  const latestAtMs = latestRun ? Date.parse(latestRun.updated_at || latestRun.created_at || "") : NaN;
  const latestRunAgeMin = Number.isFinite(latestAtMs) ? Math.max(0, (nowMs - latestAtMs) / 60000) : Infinity;

  if (latestRun && latestRun.status === "completed" && latestRun.conclusion === "failure") {
    // Auto-retry once if the failure happened in the last 10 minutes and the previous run didn't also fail.
    const prevAlsoFailed = runs[1] && runs[1].conclusion === "failure";
    if (latestRunAgeMin <= 10 && !prevAlsoFailed) {
      const dispatch = await dispatchWorkflow(env, "update.yml", fetchImpl);
      const msg = dispatch.ok
        ? `Auto-Heal: Latest update.yml failed (${latestRun.html_url}). Triggered automatic retry.`
        : `Auto-Heal FAILED: Latest update.yml failed and retry dispatch errored (${dispatch.error}).`;
      await sendTelegram(env, `[OneVPN] ${msg}`, fetchImpl);
      return { action: "retry_triggered", detail: msg };
    }
  }

  if (ageMin > staleLimitMin) {
    if (latestRunAgeMin < staleCooldownMin) {
      return {
        action: "cooldown",
        detail: `Data is ${ageMin} min old, but update.yml already ran ${Math.round(latestRunAgeMin)} min ago (cooldown ${staleCooldownMin} min).`,
      };
    }
    const dispatch = await dispatchWorkflow(env, "update.yml", fetchImpl);
    const msg = dispatch.ok
      ? `Auto-Heal: Data is ${ageMin} min old (limit ${staleLimitMin} min). Triggered update.yml.`
      : `Auto-Heal FAILED: Data is ${ageMin} min old and dispatch failed (${dispatch.error}).`;
    await sendTelegram(env, `[OneVPN] ${msg}`, fetchImpl);
    return { action: "stale_heal_triggered", detail: msg };
  }

  return { action: "healthy", detail: `Data is fresh (${ageMin} min old).` };
}

export async function handleTelegramCommand(commandText, env, fetchImpl = fetch) {
  const cmd = String(commandText || "").trim().split(/\s+/)[0].split("@")[0].toLowerCase();

  if (cmd === "/start" || cmd === "/help") {
    return [
      "OneVPN Ops Bot Commands:",
      "/status - Live server count, age, and latest workflow status",
      "/servers - Top 10 live servers (E2E & score)",
      "/countries - Server distribution by country",
      "/update - Trigger full server update now",
      "/prune - Run fast dead-server prune now",
      "/heal - Check health and auto-heal if stale/failed",
    ].join("\n");
  }

  if (cmd === "/status") {
    const [metaRes, updateRes, pruneRes] = await Promise.all([
      fetchLiveMetadata(env, fetchImpl),
      fetchLatestRuns(env, "update.yml", 1, fetchImpl),
      fetchLatestRuns(env, "prune-dead-servers.yml", 1, fetchImpl),
    ]);
    return formatStatusReport(metaRes.meta, updateRes.runs, pruneRes.runs);
  }

  if (cmd === "/servers") {
    const metaRes = await fetchLiveMetadata(env, fetchImpl);
    return formatTopServers(metaRes.meta, 10);
  }

  if (cmd === "/countries") {
    const metaRes = await fetchLiveMetadata(env, fetchImpl);
    return formatCountries(metaRes.meta);
  }

  if (cmd === "/update") {
    const res = await dispatchWorkflow(env, "update.yml", fetchImpl);
    return res.ok
      ? "Triggered full Update OneVPN Servers workflow on main."
      : `Failed to trigger update.yml: ${res.error}`;
  }

  if (cmd === "/prune") {
    const res = await dispatchWorkflow(env, "prune-dead-servers.yml", fetchImpl);
    return res.ok
      ? "Triggered fast Prune Dead Servers workflow on main."
      : `Failed to trigger prune-dead-servers.yml: ${res.error}`;
  }

  if (cmd === "/heal") {
    const res = await runAutoHealCheck(env, Date.now(), fetchImpl);
    return `Auto-Heal Check (${res.action}): ${res.detail}`;
  }

  return "Unknown command. Send /help to see available commands.";
}

export async function handleScheduledEvent(cron, env, fetchImpl = fetch, nowMs = Date.now()) {
  logInfo("cron_triggered", { cron });

  if (cron === "*/30 * * * *") {
    const runsRes = await fetchLatestRuns(env, "update.yml", 2, fetchImpl);
    const activeUpdate = (runsRes.runs || []).find(r => r.status === "in_progress" || r.status === "queued");
    if (activeUpdate) {
      logInfo("cron_update_skipped_busy", { runId: activeUpdate.id, status: activeUpdate.status });
      return { cron, action: "busy", detail: `update.yml already ${activeUpdate.status}` };
    }
    const res = await dispatchWorkflow(env, "update.yml", fetchImpl);
    logInfo("cron_update_dispatched", { ok: res.ok, status: res.status });
    if (!res.ok) {
      await sendTelegram(env, `[OneVPN] Scheduled update.yml dispatch failed: ${res.error}`, fetchImpl);
    }
    return { cron, action: "dispatch_update", ...res };
  }

  // Avoid racing with the */30 full-update trigger on :00 and :30 ticks.
  if (new Date(nowMs).getUTCMinutes() % 30 === 0) {
    logInfo("cron_prune_skipped_overlap", { cron });
    return { cron, action: "skipped_overlap_with_update" };
  }

  // 5-minute tick: run auto-heal check first, then fast dead-server prune if idle.
  const heal = await runAutoHealCheck(env, nowMs, fetchImpl);
  logInfo("cron_auto_heal_checked", { action: heal.action });
  if (heal.action !== "healthy") {
    return { cron, action: heal.action, detail: heal.detail };
  }

  const pruneRunsRes = await fetchLatestRuns(env, "prune-dead-servers.yml", 2, fetchImpl);
  const activePrune = (pruneRunsRes.runs || []).find(r => r.status === "in_progress" || r.status === "queued");
  if (activePrune) {
    logInfo("cron_prune_skipped_busy", { runId: activePrune.id, status: activePrune.status });
    return { cron, action: "busy", detail: `prune-dead-servers.yml already ${activePrune.status}` };
  }

  const pruneRes = await dispatchWorkflow(env, "prune-dead-servers.yml", fetchImpl);
  logInfo("cron_prune_dispatched", { ok: pruneRes.ok, status: pruneRes.status });
  if (!pruneRes.ok) {
    await sendTelegram(env, `[OneVPN] Scheduled prune-dead-servers.yml dispatch failed: ${pruneRes.error}`, fetchImpl);
  }
  return { cron, action: "dispatch_prune", ...pruneRes };
}

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);

      if (request.method === "GET" && url.pathname === "/health") {
        return Response.json({ ok: true, worker: "onevpn-ops" });
      }

      if (request.method === "POST" && url.pathname === "/telegram") {
        const expectedSecret = (env.TELEGRAM_WEBHOOK_SECRET || "").trim();
        const providedSecret = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
        if (!expectedSecret || !(await timingSafeEqualStrings(providedSecret, expectedSecret))) {
          logError("telegram_webhook_unauthorized");
          return Response.json({ error: "Unauthorized" }, { status: 401 });
        }

        let update;
        try {
          update = await request.json();
        } catch {
          logError("telegram_webhook_invalid_json");
          return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
        }
        const message = update && (update.message || update.edited_message);
        const chatId = message && message.chat && message.chat.id;
        const text = message && message.text;

        if (!chatId || !text) {
          return Response.json({ ok: true });
        }

        const allowedChatId = String(env.TELEGRAM_CHAT_ID || "").trim();
        if (!allowedChatId || !(await timingSafeEqualStrings(String(chatId), allowedChatId))) {
          logError("telegram_chat_rejected", { chatId: String(chatId) });
          return Response.json({ ok: true });
        }

        ctx.waitUntil((async () => {
          try {
            const reply = await handleTelegramCommand(text, env);
            await sendTelegram(env, reply);
          } catch (err) {
            logError("telegram_command_unhandled_error", {
              error: err instanceof Error ? err.message : String(err),
            });
          }
        })());

        return Response.json({ ok: true });
      }

      return Response.json({ error: "Not found" }, { status: 404 });
    } catch (error) {
      logError("fetch_unhandled_error", { error: error instanceof Error ? error.message : String(error) });
      return Response.json({ error: "Internal server error" }, { status: 500 });
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      handleScheduledEvent(controller.cron, env).catch(error => {
        logError("scheduled_unhandled_error", {
          cron: controller.cron,
          error: error instanceof Error ? error.message : String(error),
        });
      })
    );
  },
};
