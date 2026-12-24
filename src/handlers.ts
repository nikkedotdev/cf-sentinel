import type { CloudflareClient } from "./cloudflare.ts";
import {
  buildZoneActionKeyboard,
  deletePendingAction,
  formatBreakdownSections,
  formatTopIpsLines,
  getPreviousSecurityLevel,
  readPendingAction,
  resolveHostAccessStatus,
  runPatrol,
  savePreviousSecurityLevel,
  sendStatusReport,
  storePendingAction,
} from "./monitor.ts";
import { type TelegramClient, type TelegramUpdate, escapeHtml, isAllowedUser } from "./telegram.ts";
import {
  type Env,
  type HostAccessStatus,
  type PendingAction,
  parseConfig,
  timingSafeEqual,
} from "./types.ts";

interface CloudflareNotificationPayload {
  name?: string;
  text?: string;
  alert_type?: string;
  ts?: number;
  data?: Record<string, unknown>;
}

/**
 * Receives real-time push alerts from Cloudflare Notifications Custom Webhooks
 * (e.g., HTTP DDoS Attack, SSL expiry, Usage-based Billing) and relays them to Telegram.
 */
export async function handleCloudflareWebhook(
  request: Request,
  env: Env,
  tg: TelegramClient,
): Promise<Response> {
  if (!env.CF_WEBHOOK_SECRET) {
    return new Response("CF_WEBHOOK_SECRET is not configured", { status: 503 });
  }

  const provided = request.headers.get("cf-webhook-auth") ?? "";
  if (!provided || !(await timingSafeEqual(provided, env.CF_WEBHOOK_SECRET))) {
    return new Response("Unauthorized", { status: 401 });
  }

  let payload: CloudflareNotificationPayload;
  try {
    payload = (await request.json()) as CloudflareNotificationPayload;
  } catch {
    return new Response("Invalid JSON payload", { status: 400 });
  }

  const title = payload.name || payload.alert_type || "Cloudflare Alert";
  const body = payload.text || JSON.stringify(payload.data ?? {}, null, 2);

  const message = [
    `🚨 <b>[Real-Time] ${escapeHtml(title)}</b>`,
    payload.alert_type ? `Type: <code>${escapeHtml(payload.alert_type)}</code>` : "",
    "",
    escapeHtml(body).slice(0, 3200),
    "",
    "<i>Send /status to inspect all domains or toggle Under Attack Mode.</i>",
  ]
    .filter(Boolean)
    .join("\n");

  await tg.sendMessage(env.TELEGRAM_CHAT_ID, message);
  return Response.json({ ok: true });
}

function describeActionForConfirm(action: PendingAction): string {
  switch (action.type) {
    case "under_attack_on":
      return `⚠️ <b>Confirm Enable Under Attack Mode?</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\n\nVisitors will see a Cloudflare JS challenge until restored.`;
    case "under_attack_off":
      return `⚠️ <b>Confirm Restore Normal Security Level?</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>`;
    case "block_ip":
      return `⚠️ <b>Confirm Block IP?</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nIP: <code>${escapeHtml(action.ip)}</code>\n\nAdds a zone IP Access Rule (<code>mode=block</code>).`;
    case "unblock_ip":
      return `⚠️ <b>Confirm Unblock IP?</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nIP: <code>${escapeHtml(action.ip)}</code>`;
    case "refresh_top":
      return `Refreshing Top IPs for ${escapeHtml(action.zoneName)}...`;
  }
}

async function sendTopIpsForZone(
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  chatId: string | number,
  zoneId: string,
  zoneName: string,
): Promise<void> {
  const cfg = parseConfig(env);
  const now = new Date();
  const since = new Date(now.getTime() - 60 * 60 * 1000).toISOString();
  const until = now.toISOString();
  const [metrics, secLevel, breakdown, accessLookup] = await Promise.all([
    cf.queryZoneMetrics(zoneId, since, until, 250),
    cf.getZoneSecurityLevel(zoneId).catch(() => "unknown"),
    cf.queryZoneBreakdown(zoneId, since, until).catch(() => null),
    cf.listAccessAppHostnames(),
  ]);

  const hostAccessMap = new Map<string, HostAccessStatus>();
  for (const h of breakdown?.topHosts ?? []) {
    hostAccessMap.set(
      h.host,
      resolveHostAccessStatus(h.host, accessLookup, cfg.accessProtectedHosts),
    );
  }

  const keyboard = await buildZoneActionKeyboard(
    env.SENTINEL_KV,
    { id: zoneId, name: zoneName },
    secLevel,
    metrics.topIps,
  );

  const breakdownLines = formatBreakdownSections(
    metrics,
    breakdown,
    hostAccessMap,
    accessLookup,
    cfg.accessProtectedHosts,
  );

  const text = [
    `🔍 <b>Zone Traffic & Top IPs (Last 1h): ${escapeHtml(zoneName)}</b>`,
    `Requests: <b>${metrics.requests.toLocaleString("en-US")}</b> | 301: <b>${metrics.status301}</b> | 302: <b>${metrics.status302}</b> | 4xx: <b>${metrics.status4xx}</b> | 5xx: <b>${metrics.status5xx}</b> | WAF: <b>${metrics.wafEvents}</b> | Security: <code>${escapeHtml(secLevel)}</code>`,
    "",
    ...breakdownLines,
    "",
    "<b>Top Attacking IPs (1h WAF):</b>",
    formatTopIpsLines(metrics.topIps),
  ].join("\n");

  await tg.sendMessage(chatId, text, keyboard);
}

async function processTelegramUpdate(
  update: TelegramUpdate,
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
): Promise<void> {
  if (update.message) {
    const msg = update.message;
    if (!isAllowedUser(env, msg.from?.id)) return;

    const text = (msg.text ?? "").trim();
    const [rawCmd, ...args] = text.split(/\s+/);
    const cmd = (rawCmd ?? "").split("@")[0]?.toLowerCase();

    try {
      if (cmd === "/start" || cmd === "/help") {
        await tg.sendMessage(
          msg.chat.id,
          [
            "🛡️ <b>CF-Sentinel Commands</b>",
            "",
            "/status — Overview of all domains & workers (1h) + quick switches",
            "/check — Run an immediate 5-minute anomaly patrol",
            "/top &lt;domain&gt; — Top attacking IPs (1h WAF) with one-click block",
            "/help — Show this help",
          ].join("\n"),
        );
        return;
      }

      if (cmd === "/status") {
        await sendStatusReport(env, cf, tg, msg.chat.id);
        return;
      }

      if (cmd === "/check") {
        await runPatrol(env, cf, tg, { notifyIfClear: true, chatId: msg.chat.id });
        return;
      }

      if (cmd === "/top") {
        const domainQuery = args[0]?.toLowerCase();
        const zones = await cf.listActiveZones();
        if (!domainQuery) {
          const list = zones.map((z) => `• <code>/top ${escapeHtml(z.name)}</code>`).join("\n");
          await tg.sendMessage(
            msg.chat.id,
            `Specify a domain:\n${list || "<i>No active zones found</i>"}`,
          );
          return;
        }
        const match = zones.find((z) => z.name.toLowerCase() === domainQuery);
        if (!match) {
          await tg.sendMessage(
            msg.chat.id,
            `❌ Domain not found: <code>${escapeHtml(domainQuery)}</code>`,
          );
          return;
        }
        await sendTopIpsForZone(env, cf, tg, msg.chat.id, match.id, match.name);
        return;
      }
    } catch (err) {
      await tg.sendMessage(
        msg.chat.id,
        `❌ Command failed: <code>${escapeHtml(err instanceof Error ? err.message : String(err))}</code>`,
      );
    }
    return;
  }

  if (update.callback_query) {
    const cb = update.callback_query;
    if (!isAllowedUser(env, cb.from.id)) {
      await tg.answerCallbackQuery(cb.id, "Unauthorized", true).catch(() => {});
      return;
    }

    const data = cb.data ?? "";
    const chatId = cb.message?.chat.id ?? env.TELEGRAM_CHAT_ID;
    const messageId = cb.message?.message_id;
    const [prefix, actionId] = data.split(":");

    if (!prefix || !actionId) {
      await tg.answerCallbackQuery(cb.id, "Invalid action").catch(() => {});
      return;
    }

    const action = await readPendingAction(env.SENTINEL_KV, actionId);
    if (!action) {
      await tg.answerCallbackQuery(cb.id, "Action expired. Run /status to refresh.", true);
      return;
    }

    try {
      // Immediate read-only refresh
      if (prefix === "r" && action.type === "refresh_top") {
        await tg.answerCallbackQuery(cb.id, "Refreshing...");
        await sendTopIpsForZone(env, cf, tg, chatId, action.zoneId, action.zoneName);
        return;
      }

      // Stage 1: ask for explicit two-step confirmation
      if (prefix === "p") {
        await tg.answerCallbackQuery(cb.id);
        const confirmPrompt = describeActionForConfirm(action);
        const confirmButtons = [
          [
            { text: "✅ Confirm", callback_data: `y:${actionId}` },
            { text: "❌ Cancel", callback_data: `n:${actionId}` },
          ],
        ];
        await tg.sendMessage(chatId, confirmPrompt, confirmButtons);
        return;
      }

      // Cancel
      if (prefix === "n") {
        await deletePendingAction(env.SENTINEL_KV, actionId);
        await tg.answerCallbackQuery(cb.id, "Cancelled");
        if (messageId) {
          await tg.editMessageText(chatId, messageId, "❎ Action cancelled.");
        }
        return;
      }

      // Stage 2: execute confirmed destructive/state-mutating action (single-use token)
      if (prefix === "y") {
        await deletePendingAction(env.SENTINEL_KV, actionId);
        await tg.answerCallbackQuery(cb.id, "Executing...");

        if (action.type === "under_attack_on") {
          const prevLevel = await cf.getZoneSecurityLevel(action.zoneId).catch(() => "medium");
          await savePreviousSecurityLevel(env.SENTINEL_KV, action.zoneId, prevLevel);
          await cf.setZoneSecurityLevel(action.zoneId, "under_attack");

          const restoreId = await storePendingAction(env.SENTINEL_KV, {
            type: "under_attack_off",
            zoneId: action.zoneId,
            zoneName: action.zoneName,
          });
          const buttons = restoreId
            ? [[{ text: "✅ Restore Normal Mode", callback_data: `p:${restoreId}` }]]
            : undefined;
          const resultText = `🛡️ <b>Under Attack Mode ENABLED</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nPrevious level saved: <code>${escapeHtml(prevLevel)}</code>`;
          if (messageId) {
            await tg.editMessageText(chatId, messageId, resultText, buttons);
          } else {
            await tg.sendMessage(chatId, resultText, buttons);
          }
          return;
        }

        if (action.type === "under_attack_off") {
          const targetLevel = await getPreviousSecurityLevel(env.SENTINEL_KV, action.zoneId);
          await cf.setZoneSecurityLevel(action.zoneId, targetLevel);
          const resultText = `✅ <b>Security Level Restored</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nLevel: <code>${escapeHtml(targetLevel)}</code>`;
          if (messageId) {
            await tg.editMessageText(chatId, messageId, resultText);
          } else {
            await tg.sendMessage(chatId, resultText);
          }
          return;
        }

        if (action.type === "block_ip") {
          const rule = await cf.blockIpOnZone(
            action.zoneId,
            action.ip,
            `Blocked via cf-sentinel on ${new Date().toISOString()}`,
          );
          const unblockId = await storePendingAction(env.SENTINEL_KV, {
            type: "unblock_ip",
            zoneId: action.zoneId,
            zoneName: action.zoneName,
            ip: rule.ip,
            ruleId: rule.id,
          });
          const buttons = unblockId
            ? [[{ text: `🔓 Unblock ${rule.ip}`, callback_data: `p:${unblockId}` }]]
            : undefined;
          const resultText = `🚫 <b>IP Blocked</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nIP: <code>${escapeHtml(rule.ip)}</code> (<code>${rule.target}</code>)\nRule ID: <code>${escapeHtml(rule.id)}</code>`;
          if (messageId) {
            await tg.editMessageText(chatId, messageId, resultText, buttons);
          } else {
            await tg.sendMessage(chatId, resultText, buttons);
          }
          return;
        }

        if (action.type === "unblock_ip") {
          await cf.deleteZoneAccessRule(action.zoneId, action.ruleId);
          const resultText = `🔓 <b>IP Unblocked</b>\nDomain: <b>${escapeHtml(action.zoneName)}</b>\nIP: <code>${escapeHtml(action.ip)}</code>`;
          if (messageId) {
            await tg.editMessageText(chatId, messageId, resultText);
          } else {
            await tg.sendMessage(chatId, resultText);
          }
          return;
        }
      }
    } catch (err) {
      const errText = `❌ Action failed: <code>${escapeHtml(err instanceof Error ? err.message : String(err))}</code>`;
      if (messageId) {
        await tg.editMessageText(chatId, messageId, errText).catch(() => {});
      } else {
        await tg.sendMessage(chatId, errText).catch(() => {});
      }
    }
  }
}

export async function handleTelegramWebhook(
  request: Request,
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  ctx: ExecutionContext,
): Promise<Response> {
  if (!env.TELEGRAM_WEBHOOK_SECRET) {
    return new Response("TELEGRAM_WEBHOOK_SECRET is not configured", { status: 503 });
  }

  const provided = request.headers.get("X-Telegram-Bot-Api-Secret-Token") ?? "";
  if (!provided || !(await timingSafeEqual(provided, env.TELEGRAM_WEBHOOK_SECRET))) {
    return new Response("Unauthorized", { status: 401 });
  }

  let update: TelegramUpdate;
  try {
    update = (await request.json()) as TelegramUpdate;
  } catch {
    return new Response("Invalid JSON payload", { status: 400 });
  }

  // Acknowledge Telegram immediately so slow GraphQL queries never cause retries
  ctx.waitUntil(processTelegramUpdate(update, env, cf, tg));
  return Response.json({ ok: true });
}
