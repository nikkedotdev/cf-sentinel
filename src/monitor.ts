import type { CloudflareClient } from "./cloudflare.ts";
import { heartbeatStatus } from "./heartbeat.ts";
import { type InlineKeyboardButton, type TelegramClient, escapeHtml } from "./telegram.ts";
import {
  type Env,
  type PatrolSummary,
  type PendingAction,
  type TopAttackerIp,
  type ZoneInfo,
  parseConfig,
} from "./types.ts";

const ACTION_TTL_SECONDS = 600;
const PREV_SECURITY_TTL_SECONDS = 60 * 60 * 24 * 30;

interface CooldownRecord {
  value: number;
  ts: number;
}

function randomActionId(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function storePendingAction(
  kv: KVNamespace | undefined,
  action: PendingAction,
): Promise<string | null> {
  if (!kv) return null;
  const id = randomActionId();
  await kv.put(`act:${id}`, JSON.stringify(action), { expirationTtl: ACTION_TTL_SECONDS });
  return id;
}

export async function readPendingAction(
  kv: KVNamespace | undefined,
  id: string,
): Promise<PendingAction | null> {
  if (!kv) return null;
  const raw = await kv.get(`act:${id}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PendingAction;
  } catch {
    return null;
  }
}

export async function deletePendingAction(kv: KVNamespace | undefined, id: string): Promise<void> {
  if (!kv) return;
  await kv.delete(`act:${id}`);
}

export async function savePreviousSecurityLevel(
  kv: KVNamespace | undefined,
  zoneId: string,
  level: string,
): Promise<void> {
  if (!kv || level === "under_attack") return;
  await kv.put(`prev_sec:${zoneId}`, level, { expirationTtl: PREV_SECURITY_TTL_SECONDS });
}

export async function getPreviousSecurityLevel(
  kv: KVNamespace | undefined,
  zoneId: string,
): Promise<string> {
  if (!kv) return "medium";
  return (await kv.get(`prev_sec:${zoneId}`)) || "medium";
}

export async function checkCooldown(
  kv: KVNamespace | undefined,
  key: string,
  currentValue: number,
  cooldownSeconds: number,
  nowMs: number,
): Promise<{ send: boolean; escalated: boolean }> {
  if (!kv) return { send: true, escalated: false };

  const kvKey = `cd:${key}`;
  const raw = await kv.get(kvKey);
  if (raw) {
    try {
      const prev = JSON.parse(raw) as CooldownRecord;
      // Suppress repeat alerts during cooldown unless severity doubles
      if (currentValue < Math.max(prev.value * 2, prev.value + 1)) {
        return { send: false, escalated: false };
      }
      await kv.put(kvKey, JSON.stringify({ value: currentValue, ts: nowMs }), {
        expirationTtl: cooldownSeconds,
      });
      return { send: true, escalated: true };
    } catch {
      // Corrupt cache entry: treat as expired
    }
  }

  await kv.put(kvKey, JSON.stringify({ value: currentValue, ts: nowMs }), {
    expirationTtl: cooldownSeconds,
  });
  return { send: true, escalated: false };
}

export function formatTopIpsLines(topIps: TopAttackerIp[]): string {
  if (topIps.length === 0) return "<i>No firewall events in window</i>";
  return topIps
    .map(
      (item, idx) =>
        `${idx + 1}. <code>${escapeHtml(item.ip)}</code> (${escapeHtml(item.country)}) — <b>${item.count}</b> hits [${escapeHtml(item.sampleAction)}] <code>${escapeHtml(item.samplePath)}</code>`,
    )
    .join("\n");
}

export async function buildZoneActionKeyboard(
  kv: KVNamespace | undefined,
  zone: Pick<ZoneInfo, "id" | "name">,
  securityLevel: string,
  topIps: TopAttackerIp[],
): Promise<InlineKeyboardButton[][]> {
  const rows: InlineKeyboardButton[][] = [];
  if (!kv) return rows;

  const isUnderAttack = securityLevel === "under_attack";
  const toggleAction: PendingAction = isUnderAttack
    ? { type: "under_attack_off", zoneId: zone.id, zoneName: zone.name }
    : { type: "under_attack_on", zoneId: zone.id, zoneName: zone.name };

  const [toggleId, refreshId] = await Promise.all([
    storePendingAction(kv, toggleAction),
    storePendingAction(kv, { type: "refresh_top", zoneId: zone.id, zoneName: zone.name }),
  ]);

  const primaryRow: InlineKeyboardButton[] = [];
  if (toggleId) {
    primaryRow.push({
      text: isUnderAttack ? "✅ Restore Normal Mode" : "🛡️ Enable Under Attack",
      callback_data: `p:${toggleId}`,
    });
  }
  if (refreshId) {
    primaryRow.push({ text: "🔍 Refresh Top IPs", callback_data: `r:${refreshId}` });
  }
  if (primaryRow.length > 0) rows.push(primaryRow);

  for (const attacker of topIps.slice(0, 3)) {
    const blockId = await storePendingAction(kv, {
      type: "block_ip",
      zoneId: zone.id,
      zoneName: zone.name,
      ip: attacker.ip,
    });
    if (blockId) {
      rows.push([
        {
          text: `🚫 Block ${attacker.ip} (${attacker.count})`,
          callback_data: `p:${blockId}`,
        },
      ]);
    }
  }

  return rows;
}

export async function runPatrol(
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  options: { notifyIfClear?: boolean; chatId?: string | number; now?: Date } = {},
): Promise<PatrolSummary> {
  const cfg = parseConfig(env);
  const chatId = options.chatId ?? env.TELEGRAM_CHAT_ID;
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  const windowStart = new Date(nowMs - 5 * 60 * 1000).toISOString();
  const windowEnd = now.toISOString();
  const utcDayStart = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0),
  ).toISOString();

  const summary: PatrolSummary = {
    zonesScanned: 0,
    workersScanned: 0,
    dailyWorkerRequests: 0,
    alertsTriggered: 0,
    alertsSuppressed: 0,
    errors: [],
  };

  // 1. Patrol all active domains (zones)
  let zones: ZoneInfo[] = [];
  try {
    zones = await cf.listActiveZones();
    summary.zonesScanned = zones.length;
  } catch (err) {
    summary.errors.push(`Zones list failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  for (const zone of zones) {
    try {
      const metrics = await cf.queryZoneMetrics(zone.id, windowStart, windowEnd);
      const reasons: string[] = [];
      let peakMetric = 0;

      if (metrics.requests >= cfg.zoneReqThreshold) {
        reasons.push(
          `Traffic spike: <b>${metrics.requests}</b> req/5m (≥ ${cfg.zoneReqThreshold})`,
        );
        peakMetric = Math.max(peakMetric, metrics.requests);
      }
      if (metrics.status5xx >= cfg.zone5xxThreshold) {
        reasons.push(`5xx surge: <b>${metrics.status5xx}</b>/5m (≥ ${cfg.zone5xxThreshold})`);
        peakMetric = Math.max(peakMetric, metrics.status5xx);
      }
      if (metrics.wafEvents >= cfg.zoneWafThreshold) {
        reasons.push(`WAF events: <b>${metrics.wafEvents}</b>/5m (≥ ${cfg.zoneWafThreshold})`);
        peakMetric = Math.max(peakMetric, metrics.wafEvents);
      }

      if (reasons.length === 0) continue;

      const cd = await checkCooldown(
        env.SENTINEL_KV,
        `zone:${zone.id}`,
        peakMetric,
        cfg.alertCooldownSeconds,
        nowMs,
      );
      if (!cd.send) {
        summary.alertsSuppressed += 1;
        continue;
      }

      const secLevel = await cf.getZoneSecurityLevel(zone.id).catch(() => "unknown");
      const keyboard = await buildZoneActionKeyboard(
        env.SENTINEL_KV,
        zone,
        secLevel,
        metrics.topIps,
      );

      const header = cd.escalated
        ? `🚨 <b>[ESCALATION] Domain Under Attack: ${escapeHtml(zone.name)}</b>`
        : `🚨 <b>Domain Anomaly Detected: ${escapeHtml(zone.name)}</b>`;

      const text = [
        header,
        "",
        ...reasons.map((r) => `• ${r}`),
        `• 4xx: <b>${metrics.status4xx}</b> | Security: <code>${escapeHtml(secLevel)}</code>`,
        "",
        "<b>Top Attacking IPs (5m WAF):</b>",
        formatTopIpsLines(metrics.topIps.slice(0, 3)),
        ...(env.SENTINEL_KV
          ? []
          : ["", "<i>⚠️ SENTINEL_KV unbound — one-click action buttons disabled.</i>"]),
      ].join("\n");

      await tg.sendMessage(chatId, text, keyboard);
      summary.alertsTriggered += 1;
    } catch (err) {
      summary.errors.push(`Zone ${zone.name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 2. Patrol all Workers across the account (5m spike/errors + UTC daily quota guard)
  try {
    const [windowWorkers, dailyWorkers] = await Promise.all([
      cf.queryWorkerMetrics(windowStart, windowEnd),
      cf.queryWorkerMetrics(utcDayStart, windowEnd),
    ]);

    const monitoredWindow = windowWorkers.filter((w) => !cfg.ignoreWorkerNames.has(w.scriptName));
    summary.workersScanned = monitoredWindow.length;
    summary.dailyWorkerRequests = dailyWorkers.reduce((acc, w) => acc + w.requests, 0);

    for (const worker of monitoredWindow) {
      const reasons: string[] = [];
      let peakMetric = 0;

      if (worker.requests >= cfg.workerReqThreshold) {
        reasons.push(`Request spike: <b>${worker.requests}</b>/5m (≥ ${cfg.workerReqThreshold})`);
        peakMetric = Math.max(peakMetric, worker.requests);
      }
      if (worker.errors >= cfg.workerErrorThreshold) {
        reasons.push(`Errors surge: <b>${worker.errors}</b>/5m (≥ ${cfg.workerErrorThreshold})`);
        peakMetric = Math.max(peakMetric, worker.errors);
      }

      if (reasons.length === 0) continue;

      const cd = await checkCooldown(
        env.SENTINEL_KV,
        `worker:${worker.scriptName}`,
        peakMetric,
        cfg.alertCooldownSeconds,
        nowMs,
      );
      if (!cd.send) {
        summary.alertsSuppressed += 1;
        continue;
      }

      const header = cd.escalated
        ? `🚨 <b>[ESCALATION] Worker Anomaly: ${escapeHtml(worker.scriptName)}</b>`
        : `⚠️ <b>Worker Anomaly Detected: ${escapeHtml(worker.scriptName)}</b>`;

      const text = [
        header,
        "",
        ...reasons.map((r) => `• ${r}`),
        `• Subrequests (5m): <b>${worker.subrequests}</b>`,
        `• Account UTC Daily Total: <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b>`,
        "",
        "<i>Tip: Check associated domain or enable Under Attack Mode to protect Worker quota and Observability GB allowance.</i>",
      ].join("\n");

      await tg.sendMessage(chatId, text);
      summary.alertsTriggered += 1;
    }

    if (summary.dailyWorkerRequests >= cfg.workerDailyQuotaWarn) {
      const cd = await checkCooldown(
        env.SENTINEL_KV,
        "account:worker_daily_quota",
        summary.dailyWorkerRequests,
        cfg.alertCooldownSeconds * 4,
        nowMs,
      );
      if (cd.send) {
        const topScripts = dailyWorkers
          .slice(0, 5)
          .map(
            (w) =>
              `• <code>${escapeHtml(w.scriptName)}</code>: <b>${w.requests.toLocaleString("en-US")}</b> req (${w.errors} err)`,
          )
          .join("\n");

        const text = [
          "💸 <b>Worker Daily Quota / Cost Guard Alert</b>",
          "",
          `Account UTC daily requests reached <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b> (warn ≥ ${cfg.workerDailyQuotaWarn.toLocaleString("en-US")}).`,
          "",
          "<b>Top Workers Today:</b>",
          topScripts || "<i>None</i>",
        ].join("\n");

        await tg.sendMessage(chatId, text);
        summary.alertsTriggered += 1;
      } else {
        summary.alertsSuppressed += 1;
      }
    }
  } catch (err) {
    summary.errors.push(
      `Workers patrol failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (options.notifyIfClear && summary.alertsTriggered === 0) {
    const errLine =
      summary.errors.length > 0
        ? `\n\n⚠️ Partial errors:\n${summary.errors.map((e) => `• ${escapeHtml(e)}`).join("\n")}`
        : "";
    await tg.sendMessage(
      chatId,
      `✅ <b>Patrol Clear</b>\nScanned <b>${summary.zonesScanned}</b> domains & <b>${summary.workersScanned}</b> active workers (5m).\nAccount UTC daily Worker requests: <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b>.${errLine}`,
    );
  }

  return summary;
}

export async function sendStatusReport(
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  chatId: string | number,
  now = new Date(),
): Promise<void> {
  const nowMs = now.getTime();
  const oneHourAgo = new Date(nowMs - 60 * 60 * 1000).toISOString();
  const nowIso = now.toISOString();
  const utcDayStart = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0),
  ).toISOString();

  const heartbeat = await heartbeatStatus(env, nowMs);
  const [zones, scriptNames, hourWorkers, dailyWorkers] = await Promise.all([
    cf.listActiveZones(),
    cf.listWorkerScripts().catch(() => [] as string[]),
    cf.queryWorkerMetrics(oneHourAgo, nowIso),
    cf.queryWorkerMetrics(utcDayStart, nowIso),
  ]).catch(async (error) => {
    await tg.sendMessage(chatId, heartbeat);
    throw error;
  });

  const zoneLines: string[] = [];
  const keyboard: InlineKeyboardButton[][] = [];

  for (const zone of zones) {
    const [metrics, secLevel] = await Promise.all([
      cf.queryZoneMetrics(zone.id, oneHourAgo, nowIso, 100).catch(() => null),
      cf.getZoneSecurityLevel(zone.id).catch(() => "unknown"),
    ]);

    const badge = secLevel === "under_attack" ? "🛡️" : "🟢";
    if (metrics) {
      zoneLines.push(
        `${badge} <b>${escapeHtml(zone.name)}</b> [<code>${escapeHtml(secLevel)}</code>]\n   1h: <b>${metrics.requests}</b> req | 5xx: <b>${metrics.status5xx}</b> | WAF: <b>${metrics.wafEvents}</b>`,
      );
    } else {
      zoneLines.push(
        `${badge} <b>${escapeHtml(zone.name)}</b> [<code>${escapeHtml(secLevel)}</code>] (metrics unavailable)`,
      );
    }

    if (env.SENTINEL_KV) {
      const isUa = secLevel === "under_attack";
      const [toggleId, topId] = await Promise.all([
        storePendingAction(env.SENTINEL_KV, {
          type: isUa ? "under_attack_off" : "under_attack_on",
          zoneId: zone.id,
          zoneName: zone.name,
        }),
        storePendingAction(env.SENTINEL_KV, {
          type: "refresh_top",
          zoneId: zone.id,
          zoneName: zone.name,
        }),
      ]);
      const row: InlineKeyboardButton[] = [];
      if (toggleId) {
        row.push({
          text: isUa ? `✅ Restore ${zone.name}` : `🛡️ UA ${zone.name}`,
          callback_data: `p:${toggleId}`,
        });
      }
      if (topId) {
        row.push({ text: "🔍 Top IPs", callback_data: `r:${topId}` });
      }
      if (row.length > 0) keyboard.push(row);
    }
  }

  const workerMap = new Map(hourWorkers.map((w) => [w.scriptName, w]));
  const allNames = [...new Set([...scriptNames, ...hourWorkers.map((w) => w.scriptName)])].sort();
  const workerLines = allNames.slice(0, 15).map((name) => {
    const m = workerMap.get(name);
    const reqs = m?.requests ?? 0;
    const errs = m?.errors ?? 0;
    const icon = errs > 0 ? "🟡" : "⚡";
    return `${icon} <code>${escapeHtml(name)}</code> — 1h: <b>${reqs}</b> req | <b>${errs}</b> err`;
  });

  const dailyTotal = dailyWorkers.reduce((acc, w) => acc + w.requests, 0);
  const cfg = parseConfig(env);

  const lines = [
    "📡 <b>CF-Sentinel Account Status</b>",
    heartbeat,
    "",
    `<b>Domains (${zones.length}):</b>`,
    ...(zoneLines.length > 0 ? zoneLines : ["<i>No active zones found</i>"]),
    "",
    `<b>Workers (${allNames.length}) — UTC Today: ${dailyTotal.toLocaleString("en-US")} / warn ${cfg.workerDailyQuotaWarn.toLocaleString("en-US")}:</b>`,
    ...(workerLines.length > 0 ? workerLines : ["<i>No workers found</i>"]),
    ...(env.SENTINEL_KV
      ? []
      : ["", "<i>⚠️ SENTINEL_KV not bound: buttons & cooldowns inactive.</i>"]),
  ];

  await tg.sendMessage(chatId, lines.join("\n"), keyboard);
}
