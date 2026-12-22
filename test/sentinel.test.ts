import { describe, expect, it } from "vitest";
import { CloudflareClient, detectIpTarget } from "../src/cloudflare.ts";
import { handleCloudflareWebhook, handleTelegramWebhook } from "../src/handlers.ts";
import { checkCooldown, runPatrol, storePendingAction } from "../src/monitor.ts";
import { TelegramClient, escapeHtml, isAllowedUser } from "../src/telegram.ts";
import { type Env, timingSafeEqual } from "../src/types.ts";

class MemoryKV {
  store = new Map<string, string>();
  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }
  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }
  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

function makeEnv(kv?: MemoryKV, overrides: Partial<Env> = {}): Env {
  return {
    CLOUDFLARE_ACCOUNT_ID: "acc_test_123",
    CLOUDFLARE_API_TOKEN: "cf_tok_test",
    TELEGRAM_BOT_TOKEN: "tg_bot_test",
    TELEGRAM_CHAT_ID: "999001",
    ALLOWED_TELEGRAM_USER_IDS: "111222, 333444",
    TELEGRAM_WEBHOOK_SECRET: "tg_secret_xyz",
    CF_WEBHOOK_SECRET: "cf_secret_abc",
    SENTINEL_KV: kv as unknown as KVNamespace,
    ZONE_REQ_THRESHOLD: "500",
    ZONE_5XX_THRESHOLD: "20",
    ZONE_WAF_THRESHOLD: "3",
    WORKER_REQ_THRESHOLD: "1000",
    WORKER_ERROR_THRESHOLD: "10",
    WORKER_DAILY_QUOTA_WARN: "80000",
    ALERT_COOLDOWN_SECONDS: "900",
    IGNORE_WORKER_NAMES: "cf-sentinel",
    ...overrides,
  };
}

function makeCtx(): { ctx: ExecutionContext; flush: () => Promise<void> } {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(p: Promise<unknown>) {
      pending.push(p);
    },
    passThroughOnException() {},
  } as unknown as ExecutionContext;
  return {
    ctx,
    flush: async () => {
      await Promise.all(pending);
    },
  };
}

describe("IP target detection & security helpers", () => {
  it("validates IPv4 and IPv6 strictly", () => {
    expect(detectIpTarget("203.0.113.42")).toBe("ip");
    expect(detectIpTarget("0.0.0.0")).toBe("ip");
    expect(detectIpTarget("2001:db8::ff00:42:8329")).toBe("ip6");
    expect(detectIpTarget("2001:0db8:85a3:0000:0000:8a2e:0370:7334")).toBe("ip6");

    expect(detectIpTarget("256.0.0.1")).toBeNull();
    expect(detectIpTarget("01.2.3.4")).toBeNull();
    expect(detectIpTarget("2001:db8:::1")).toBeNull();
    expect(detectIpTarget("not-an-ip")).toBeNull();
    expect(detectIpTarget("")).toBeNull();
  });

  it("enforces fail-closed Telegram user allowlist", () => {
    const env = makeEnv();
    expect(isAllowedUser(env, 111222)).toBe(true);
    expect(isAllowedUser(env, 333444)).toBe(true);
    expect(isAllowedUser(env, 999999)).toBe(false);
    expect(isAllowedUser(env, undefined)).toBe(false);

    const emptyEnv = makeEnv(undefined, { ALLOWED_TELEGRAM_USER_IDS: "" });
    expect(isAllowedUser(emptyEnv, 111222)).toBe(false);
  });

  it("performs constant-time secret comparison and HTML escaping", async () => {
    expect(await timingSafeEqual("abc123", "abc123")).toBe(true);
    expect(await timingSafeEqual("abc123", "abc124")).toBe(false);
    expect(await timingSafeEqual("short", "much-longer-secret")).toBe(false);
    expect(escapeHtml("<script>&test</script>")).toBe("&lt;script&gt;&amp;test&lt;/script&gt;");
  });
});

describe("Cloudflare real-time notification webhook", () => {
  it("fails closed when secret is missing or mismatched, and relays valid alerts", async () => {
    const sent: Array<Record<string, unknown>> = [];
    const tg = new TelegramClient("tg_bot_test", (async (_url, init) => {
      sent.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return new Response(JSON.stringify({ ok: true }));
    }) as typeof fetch);

    const noSecretEnv = makeEnv(undefined, { CF_WEBHOOK_SECRET: "" });
    const res503 = await handleCloudflareWebhook(
      new Request("https://sentinel.test/webhook/cloudflare", { method: "POST" }),
      noSecretEnv,
      tg,
    );
    expect(res503.status).toBe(503);

    const env = makeEnv();
    const res401 = await handleCloudflareWebhook(
      new Request("https://sentinel.test/webhook/cloudflare", {
        method: "POST",
        headers: { "cf-webhook-auth": "wrong" },
        body: JSON.stringify({ name: "DDoS" }),
      }),
      env,
      tg,
    );
    expect(res401.status).toBe(401);

    const res200 = await handleCloudflareWebhook(
      new Request("https://sentinel.test/webhook/cloudflare", {
        method: "POST",
        headers: { "cf-webhook-auth": "cf_secret_abc" },
        body: JSON.stringify({
          name: "HTTP DDoS Attack Alert",
          alert_type: "dos_attack_l7",
          text: "Mitigated <5000> req/s on example.com",
        }),
      }),
      env,
      tg,
    );
    expect(res200.status).toBe(200);
    expect(sent).toHaveLength(1);
    expect(String(sent[0]?.text)).toContain("HTTP DDoS Attack Alert");
    expect(String(sent[0]?.text)).toContain("&lt;5000&gt;");
  });
});

describe("Patrol anomaly detection, cooldown & escalation", () => {
  it("detects zone attack + worker spike + daily quota, respects cooldown and escalates at 2x", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
    let zoneRequests = 1200;

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [{ id: "zone_1", name: "example.uk", status: "active", plan: { name: "Free" } }],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/graphql")) {
        const payload = JSON.parse(String(init?.body)) as { query: string };
        if (payload.query.includes("ZoneSecurityWindow")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    httpRequestsAdaptiveGroups: [
                      { count: zoneRequests, dimensions: { edgeResponseStatus: 200 } },
                      { count: 5, dimensions: { edgeResponseStatus: 500 } },
                    ],
                    firewallEventsAdaptive: [
                      {
                        clientIP: "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                        clientCountryName: "RU",
                        clientRequestPath: "/.env",
                        action: "block",
                      },
                      {
                        clientIP: "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                        clientCountryName: "RU",
                        clientRequestPath: "/wp-login.php",
                        action: "block",
                      },
                      {
                        clientIP: "203.0.113.99",
                        clientCountryName: "CN",
                        clientRequestPath: "/api/admin",
                        action: "managed_challenge",
                      },
                    ],
                  },
                ],
              },
            },
          });
        }
        // AccountWorkersWindow (called twice: 5m window and UTC day)
        return Response.json({
          data: {
            viewer: {
              accounts: [
                {
                  workersInvocationsAdaptive: [
                    {
                      dimensions: { scriptName: "cf-sentinel" },
                      sum: { requests: 99999, errors: 50, subrequests: 10 },
                    },
                    {
                      dimensions: { scriptName: "my-api" },
                      sum: { requests: 1500, errors: 12, subrequests: 20 },
                    },
                  ],
                },
              ],
            },
          },
        });
      }
      throw new Error(`Unexpected CF URL: ${u}`);
    }) as typeof fetch;

    const tgFetch: typeof fetch = (async (url, init) => {
      const method = String(url).split("/").pop() ?? "";
      tgCalls.push({ method, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    // Run 1: triggers zone alert + my-api worker alert + daily quota alert (ignores cf-sentinel self-alert)
    const run1 = await runPatrol(env, cf, tg, { now: new Date("2026-12-22T12:00:00Z") });
    expect(run1.zonesScanned).toBe(1);
    expect(run1.workersScanned).toBe(1);
    expect(run1.alertsTriggered).toBe(3);
    expect(run1.alertsSuppressed).toBe(0);

    // Verify all inline callback_data stay well within Telegram's 64-byte limit even with full IPv6
    const zoneAlert = tgCalls[0]?.body;
    const markup = zoneAlert?.reply_markup as {
      inline_keyboard: Array<Array<{ callback_data: string }>>;
    };
    expect(markup.inline_keyboard.length).toBeGreaterThanOrEqual(2);
    for (const row of markup.inline_keyboard) {
      for (const btn of row) {
        expect(new TextEncoder().encode(btn.callback_data).length).toBeLessThanOrEqual(64);
      }
    }

    // Run 2 within cooldown with same volume: suppressed
    const run2 = await runPatrol(env, cf, tg, { now: new Date("2026-12-22T12:05:00Z") });
    expect(run2.alertsTriggered).toBe(0);
    expect(run2.alertsSuppressed).toBe(3);

    // Run 3 within cooldown but 2.5x zone spike: escalates!
    zoneRequests = 3000;
    const run3 = await runPatrol(env, cf, tg, { now: new Date("2026-12-22T12:10:00Z") });
    expect(run3.alertsTriggered).toBe(1);
    expect(String(tgCalls[tgCalls.length - 1]?.body.text)).toContain("[ESCALATION]");
  });

  it("handles cooldown check helper directly", async () => {
    const kv = new MemoryKV();
    const first = await checkCooldown(kv as unknown as KVNamespace, "z:1", 100, 900, 1000);
    expect(first).toEqual({ send: true, escalated: false });
    const dup = await checkCooldown(kv as unknown as KVNamespace, "z:1", 150, 900, 2000);
    expect(dup).toEqual({ send: false, escalated: false });
    const esc = await checkCooldown(kv as unknown as KVNamespace, "z:1", 200, 900, 3000);
    expect(esc).toEqual({ send: true, escalated: true });
  });
});

describe("Telegram two-step active defense (Under Attack & IP Block)", () => {
  it("requires confirmation before toggling Under Attack Mode and blocking an IP", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const cfMutCalls: Array<{ method: string; url: string; body?: unknown }> = [];
    const tgMsgs: Array<Record<string, unknown>> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      const method = init?.method ?? "GET";
      if (u.includes("/settings/security_level") && method === "GET") {
        return Response.json({ success: true, result: { value: "high" } });
      }
      if (u.includes("/settings/security_level") && method === "PATCH") {
        const body = JSON.parse(String(init?.body)) as { value: string };
        cfMutCalls.push({ method, url: u, body });
        return Response.json({ success: true, result: { value: body.value } });
      }
      if (u.includes("/firewall/access_rules/rules") && method === "POST") {
        const body = JSON.parse(String(init?.body));
        cfMutCalls.push({ method, url: u, body });
        return Response.json({ success: true, result: { id: "rule_999" } });
      }
      if (u.includes("/firewall/access_rules/rules/rule_999") && method === "DELETE") {
        cfMutCalls.push({ method, url: u });
        return Response.json({ success: true, result: { id: "rule_999" } });
      }
      throw new Error(`Unexpected CF request: ${method} ${u}`);
    }) as typeof fetch;

    const tgFetch: typeof fetch = (async (_url, init) => {
      tgMsgs.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    // Unauthorized secret rejected
    const { ctx: badCtx } = makeCtx();
    const badRes = await handleTelegramWebhook(
      new Request("https://sentinel.test/webhook/telegram", {
        method: "POST",
        headers: { "X-Telegram-Bot-Api-Secret-Token": "wrong" },
        body: "{}",
      }),
      env,
      cf,
      tg,
      badCtx,
    );
    expect(badRes.status).toBe(401);

    // Seed pending Under Attack enable action
    const uaId = await storePendingAction(kv as unknown as KVNamespace, {
      type: "under_attack_on",
      zoneId: "zone_1",
      zoneName: "example.uk",
    });
    expect(uaId).toBeTruthy();

    // Stage 1 click (p:<id>): must ask for confirmation, NOT mutate Cloudflare
    const stage1 = makeCtx();
    await handleTelegramWebhook(
      new Request("https://sentinel.test/webhook/telegram", {
        method: "POST",
        headers: { "X-Telegram-Bot-Api-Secret-Token": "tg_secret_xyz" },
        body: JSON.stringify({
          update_id: 1,
          callback_query: {
            id: "cb1",
            from: { id: 111222 },
            message: { message_id: 10, chat: { id: 999001 } },
            data: `p:${uaId}`,
          },
        }),
      }),
      env,
      cf,
      tg,
      stage1.ctx,
    );
    await stage1.flush();
    expect(cfMutCalls).toHaveLength(0);

    // Stage 2 confirm (y:<id>): enables Under Attack & saves prior "high" level
    const stage2 = makeCtx();
    await handleTelegramWebhook(
      new Request("https://sentinel.test/webhook/telegram", {
        method: "POST",
        headers: { "X-Telegram-Bot-Api-Secret-Token": "tg_secret_xyz" },
        body: JSON.stringify({
          update_id: 2,
          callback_query: {
            id: "cb2",
            from: { id: 111222 },
            message: { message_id: 11, chat: { id: 999001 } },
            data: `y:${uaId}`,
          },
        }),
      }),
      env,
      cf,
      tg,
      stage2.ctx,
    );
    await stage2.flush();
    expect(cfMutCalls).toHaveLength(1);
    expect(cfMutCalls[0]?.body).toEqual({ value: "under_attack" });
    expect(kv.store.get("prev_sec:zone_1")).toBe("high");

    // Block IPv6 confirmation flow
    const blockId = await storePendingAction(kv as unknown as KVNamespace, {
      type: "block_ip",
      zoneId: "zone_1",
      zoneName: "example.uk",
      ip: "2001:db8::42",
    });
    const stageBlock = makeCtx();
    await handleTelegramWebhook(
      new Request("https://sentinel.test/webhook/telegram", {
        method: "POST",
        headers: { "X-Telegram-Bot-Api-Secret-Token": "tg_secret_xyz" },
        body: JSON.stringify({
          update_id: 3,
          callback_query: {
            id: "cb3",
            from: { id: 111222 },
            message: { message_id: 12, chat: { id: 999001 } },
            data: `y:${blockId}`,
          },
        }),
      }),
      env,
      cf,
      tg,
      stageBlock.ctx,
    );
    await stageBlock.flush();
    expect(cfMutCalls).toHaveLength(2);
    expect(cfMutCalls[1]?.body).toMatchObject({
      mode: "block",
      configuration: { target: "ip6", value: "2001:db8::42" },
    });
  });
});
