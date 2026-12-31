import { describe, expect, it } from "vitest";
import { CloudflareClient, detectIpTarget } from "../src/cloudflare.ts";
import { handleCloudflareWebhook, handleTelegramWebhook } from "../src/handlers.ts";
import { assessZoneAnomaly, checkCooldown, runPatrol, storePendingAction } from "../src/monitor.ts";
import { TelegramClient, escapeHtml, isAllowedUser } from "../src/telegram.ts";
import {
  type Env,
  extractAccessHostPattern,
  isScannerProbePath,
  matchesHostPattern,
  parseConfig,
  timingSafeEqual,
} from "../src/types.ts";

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
      if (u.includes("/access/apps")) {
        return Response.json({
          success: true,
          result: [],
          result_info: { page: 1, total_pages: 1 },
        });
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
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: zoneRequests,
                        dimensions: {
                          clientRequestHTTPHost: "app.example.uk",
                          edgeResponseStatus: 200,
                        },
                      },
                      {
                        count: 5,
                        dimensions: {
                          clientRequestHTTPHost: "app.example.uk",
                          edgeResponseStatus: 500,
                        },
                      },
                    ],
                    byCountry: [{ count: zoneRequests, dimensions: { clientCountryName: "RU" } }],
                    byPath: [{ count: zoneRequests, dimensions: { clientRequestPath: "/api/v1" } }],
                    byMinute: [
                      {
                        count: Math.floor(zoneRequests / 2),
                        dimensions: { datetimeMinute: "2026-12-22T11:58:00Z" },
                      },
                      {
                        count: Math.ceil(zoneRequests / 2),
                        dimensions: { datetimeMinute: "2026-12-22T11:59:00Z" },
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

describe("Access host pattern matching & Cloudflare Access lookup", () => {
  it("normalizes host-wide Access entries and ignores path-scoped apps", () => {
    expect(extractAccessHostPattern("beszel.example.uk")).toBe("beszel.example.uk");
    expect(extractAccessHostPattern("https://Beszel.Example.uk:443/*")).toBe("beszel.example.uk");
    expect(extractAccessHostPattern("*.internal.example.uk")).toBe("*.internal.example.uk");
    expect(extractAccessHostPattern("example.uk/admin")).toBeNull();
    expect(extractAccessHostPattern("example.uk/admin/*")).toBeNull();
    expect(extractAccessHostPattern("not a host")).toBeNull();

    expect(matchesHostPattern("beszel.example.uk", "beszel.example.uk")).toBe(true);
    expect(matchesHostPattern("beszel.example.uk", "*.example.uk")).toBe(true);
    expect(matchesHostPattern("example.uk", "*.example.uk")).toBe(false);
  });

  it("extracts self_hosted Access apps and reports 403 unauthorized without throwing", async () => {
    const cfOk = new CloudflareClient("acc_test_123", "cf_tok_test", (async () =>
      Response.json({
        success: true,
        result: [
          {
            type: "self_hosted",
            domain: "beszel.example.uk",
            self_hosted_domains: ["status.example.uk"],
            destinations: [
              { type: "public", uri: "https://grafana.example.uk/*" },
              { type: "public", uri: "example.uk/admin" },
            ],
          },
          {
            type: "bookmark",
            domain: "bookmark.example.uk",
          },
        ],
        result_info: { page: 1, total_pages: 1 },
      })) as typeof fetch);

    const okRes = await cfOk.listAccessAppHostnames();
    expect(okRes.status).toBe("ok");
    expect(okRes.hostPatterns.has("beszel.example.uk")).toBe(true);
    expect(okRes.hostPatterns.has("status.example.uk")).toBe(true);
    expect(okRes.hostPatterns.has("grafana.example.uk")).toBe(true);
    expect(okRes.hostPatterns.has("example.uk")).toBe(false);
    expect(okRes.hostPatterns.has("bookmark.example.uk")).toBe(false);

    const cfForbidden = new CloudflareClient(
      "acc_test_123",
      "cf_tok_test",
      (async () =>
        new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10000, message: "Authentication error" }],
          }),
          { status: 403 },
        )) as typeof fetch,
    );

    const authRes = await cfForbidden.listAccessAppHostnames();
    expect(authRes.status).toBe("unauthorized");
    expect(authRes.hostPatterns.size).toBe(0);
  });
});

describe("Synthetic regressions: incident-style Access scan vs true origin attack", () => {
  function makeDispersedPaths(count: number): Array<{
    count: number;
    dimensions: { clientRequestPath: string };
  }> {
    const samples = ["/.env", "/wp-login.php", "/admin", "/.git/config", "/robots.txt"];
    return Array.from({ length: count }, (_, idx) => ({
      count: idx < 5 ? 4 - Math.floor(idx / 2) : 1,
      dimensions: { clientRequestPath: samples[idx] ?? `/probe-${idx}` },
    }));
  }

  it("(a1) incident pattern (1095 req, beszel, 301/302, HK, Access API) recommends Observe and hides Under Attack button", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv, { ZONE_REQ_THRESHOLD: "1000", ZONE_5XX_THRESHOLD: "50" });
    const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [
            {
              id: "zone_ex",
              name: "example.uk",
              status: "active",
              plan: { name: "Free" },
            },
          ],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/access/apps")) {
        return Response.json({
          success: true,
          result: [{ type: "self_hosted", domain: "beszel.example.uk" }],
          result_info: { page: 1, total_pages: 1 },
        });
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
                      { count: 120, dimensions: { edgeResponseStatus: 301 } },
                      { count: 973, dimensions: { edgeResponseStatus: 302 } },
                      { count: 2, dimensions: { edgeResponseStatus: 404 } },
                    ],
                    firewallEventsAdaptive: [],
                  },
                ],
              },
            },
          });
        }
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: 120,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 301,
                        },
                      },
                      {
                        count: 973,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 302,
                        },
                      },
                      {
                        count: 2,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 404,
                        },
                      },
                    ],
                    byCountry: [{ count: 1095, dimensions: { clientCountryName: "HK" } }],
                    byPath: makeDispersedPaths(200),
                    byMinute: [
                      { count: 420, dimensions: { datetimeMinute: "2026-12-24T15:12:00Z" } },
                      { count: 675, dimensions: { datetimeMinute: "2026-12-24T15:13:00Z" } },
                    ],
                  },
                ],
              },
            },
          });
        }
        return Response.json({
          data: { viewer: { accounts: [{ workersInvocationsAdaptive: [] }] } },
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

    const summary = await runPatrol(env, cf, tg, { now: new Date("2026-12-24T15:16:00Z") });
    expect(summary.alertsTriggered).toBe(1);
    expect(summary.errors).toEqual([]);

    const alertText = String(tgCalls[0]?.body.text);
    expect(alertText).toContain("Domain Anomaly [Observe]: example.uk");
    expect(alertText).toContain("beszel.example.uk");
    expect(alertText).toContain("🔒 Access (API)");
    expect(alertText).toContain("301: <b>120</b>");
    expect(alertText).toContain("302: <b>973</b>");
    expect(alertText).toContain("4xx: <b>2</b>");
    expect(alertText).toContain("5xx: <b>0</b>");
    expect(alertText).toContain("HK: <b>1,095</b> (100%)");
    expect(alertText).toContain("200+ unique · dispersed scan");
    expect(alertText).toContain("subsided");
    expect(alertText).toContain("Observe only — do NOT enable Under Attack Mode");

    const markup = tgCalls[0]?.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    const buttonTexts = markup.inline_keyboard.flat().map((b) => b.text);
    expect(buttonTexts).toContain("🔍 Refresh Top IPs");
    expect(buttonTexts.some((t) => t.includes("Enable Under Attack"))).toBe(false);
  });

  it("(a2) incident pattern with 403 Access API falls back to ACCESS_PROTECTED_HOSTS config and states API limit honestly", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv, {
      ZONE_REQ_THRESHOLD: "1000",
      ACCESS_PROTECTED_HOSTS: "beszel.example.uk",
    });
    const tgCalls: Array<{ body: Record<string, unknown> }> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [
            {
              id: "zone_ex",
              name: "example.uk",
              status: "active",
              plan: { name: "Free" },
            },
          ],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/access/apps")) {
        return new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10000, message: "Authentication error" }],
          }),
          { status: 403 },
        );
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
                      { count: 1093, dimensions: { edgeResponseStatus: 302 } },
                      { count: 2, dimensions: { edgeResponseStatus: 404 } },
                    ],
                    firewallEventsAdaptive: [],
                  },
                ],
              },
            },
          });
        }
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: 1093,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 302,
                        },
                      },
                      {
                        count: 2,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 404,
                        },
                      },
                    ],
                    byCountry: [{ count: 1095, dimensions: { clientCountryName: "HK" } }],
                    byPath: makeDispersedPaths(120),
                    byMinute: [
                      { count: 1095, dimensions: { datetimeMinute: "2026-12-24T15:13:00Z" } },
                    ],
                  },
                ],
              },
            },
          });
        }
        return Response.json({
          data: { viewer: { accounts: [{ workersInvocationsAdaptive: [] }] } },
        });
      }
      throw new Error(`Unexpected CF URL: ${u}`);
    }) as typeof fetch;

    const tgFetch: typeof fetch = (async (_url, init) => {
      tgCalls.push({ body: JSON.parse(String(init?.body)) as Record<string, unknown> });
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    await runPatrol(env, cf, tg, { now: new Date("2026-12-24T15:16:00Z") });
    const alertText = String(tgCalls[0]?.body.text);
    expect(alertText).toContain("Domain Anomaly [Observe]: example.uk");
    expect(alertText).toContain("🔒 Access (config)");
    expect(alertText).toContain("token lacks Account Access:Read");
    expect(alertText).toContain("using ACCESS_PROTECTED_HOSTS config");
  });

  it("(a3) never guesses Access protection when API lacks permission and host is not in config", () => {
    const cfg = parseConfig(makeEnv(undefined, { ZONE_REQ_THRESHOLD: "1000" }));
    const assessment = assessZoneAnomaly({
      metrics: {
        requests: 1095,
        status2xx: 0,
        status301: 120,
        status302: 973,
        status3xx: 1093,
        status4xx: 2,
        status5xx: 0,
        wafEvents: 0,
        topIps: [],
      },
      breakdown: {
        topHosts: [
          {
            host: "beszel.example.uk",
            requests: 1095,
            status2xx: 0,
            status301: 120,
            status302: 973,
            status3xx: 1093,
            status4xx: 2,
            status5xx: 0,
          },
        ],
        topCountries: [{ country: "HK", requests: 1095 }],
        topPaths: [{ path: "/.env", requests: 3 }],
        uniquePathCount: 200,
        uniquePathsTruncated: true,
        minuteBuckets: [{ minute: "2026-12-24T15:13:00Z", requests: 1095 }],
      },
      accessLookup: { status: "unauthorized", hostPatterns: new Set(), error: "HTTP 403" },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-24T15:16:00Z"),
    });

    expect(assessment.hostAccessMap.get("beszel.example.uk")).toBe("unknown_no_permission");
    expect(assessment.level).toBe("investigate");
    expect(assessment.showUnderAttackButton).toBe(false);
    expect(assessment.guidance).toContain("Access protection could not be verified");
  });

  it("(b2) sustained non-redirect traffic surge without 5xx still escalates to Under Attack", () => {
    const cfg = parseConfig(makeEnv(undefined, { ZONE_REQ_THRESHOLD: "1000" }));
    const assessment = assessZoneAnomaly({
      metrics: {
        requests: 2200,
        status2xx: 2150,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 50,
        status5xx: 0,
        wafEvents: 0,
        topIps: [],
      },
      breakdown: {
        topHosts: [
          {
            host: "api.example.uk",
            requests: 2200,
            status2xx: 2150,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 50,
            status5xx: 0,
          },
        ],
        topCountries: [{ country: "US", requests: 2200 }],
        topPaths: [{ path: "/api/heavy", requests: 2100 }],
        uniquePathCount: 5,
        uniquePathsTruncated: false,
        minuteBuckets: [
          { minute: "2026-12-24T15:13:00Z", requests: 600 },
          { minute: "2026-12-24T15:14:00Z", requests: 750 },
          { minute: "2026-12-24T15:15:00Z", requests: 850 },
        ],
      },
      accessLookup: { status: "ok", hostPatterns: new Set(["beszel.example.uk"]) },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-24T15:16:00Z"),
    });

    expect(assessment.level).toBe("under_attack");
    expect(assessment.showUnderAttackButton).toBe(true);
    expect(assessment.trend.ongoing).toBe(true);
    expect(assessment.originImpacted).toBe(true);
  });

  it("(b) true attack pattern (sustained burst + 5xx surge) recommends Escalate and shows Under Attack button", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv, {
      ZONE_REQ_THRESHOLD: "1000",
      ZONE_5XX_THRESHOLD: "50",
      ZONE_WAF_THRESHOLD: "50",
    });
    const tgCalls: Array<{ body: Record<string, unknown> }> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [
            {
              id: "zone_ex",
              name: "example.uk",
              status: "active",
              plan: { name: "Free" },
            },
          ],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/access/apps")) {
        return Response.json({
          success: true,
          result: [{ type: "self_hosted", domain: "beszel.example.uk" }],
          result_info: { page: 1, total_pages: 1 },
        });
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
                      { count: 2088, dimensions: { edgeResponseStatus: 200 } },
                      { count: 12, dimensions: { edgeResponseStatus: 302 } },
                      { count: 410, dimensions: { edgeResponseStatus: 429 } },
                      { count: 340, dimensions: { edgeResponseStatus: 502 } },
                    ],
                    firewallEventsAdaptive: Array.from({ length: 60 }, (_, idx) => ({
                      clientIP: idx < 40 ? "203.0.113.55" : "198.51.100.77",
                      clientCountryName: idx < 40 ? "RU" : "US",
                      clientRequestPath: "/api/search",
                      action: "managed_challenge",
                    })),
                  },
                ],
              },
            },
          });
        }
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: 1986,
                        dimensions: {
                          clientRequestHTTPHost: "api.example.uk",
                          edgeResponseStatus: 200,
                        },
                      },
                      {
                        count: 410,
                        dimensions: {
                          clientRequestHTTPHost: "api.example.uk",
                          edgeResponseStatus: 429,
                        },
                      },
                      {
                        count: 340,
                        dimensions: {
                          clientRequestHTTPHost: "api.example.uk",
                          edgeResponseStatus: 502,
                        },
                      },
                      {
                        count: 114,
                        dimensions: {
                          clientRequestHTTPHost: "example.uk",
                          edgeResponseStatus: 200,
                        },
                      },
                    ],
                    byCountry: [
                      { count: 1620, dimensions: { clientCountryName: "RU" } },
                      { count: 780, dimensions: { clientCountryName: "US" } },
                      { count: 450, dimensions: { clientCountryName: "CN" } },
                    ],
                    byPath: [
                      { count: 2100, dimensions: { clientRequestPath: "/api/search" } },
                      { count: 610, dimensions: { clientRequestPath: "/api/login" } },
                      { count: 140, dimensions: { clientRequestPath: "/" } },
                    ],
                    byMinute: [
                      { count: 410, dimensions: { datetimeMinute: "2026-12-24T15:12:00Z" } },
                      { count: 620, dimensions: { datetimeMinute: "2026-12-24T15:13:00Z" } },
                      { count: 840, dimensions: { datetimeMinute: "2026-12-24T15:14:00Z" } },
                      { count: 980, dimensions: { datetimeMinute: "2026-12-24T15:15:00Z" } },
                    ],
                  },
                ],
              },
            },
          });
        }
        return Response.json({
          data: { viewer: { accounts: [{ workersInvocationsAdaptive: [] }] } },
        });
      }
      throw new Error(`Unexpected CF URL: ${u}`);
    }) as typeof fetch;

    const tgFetch: typeof fetch = (async (_url, init) => {
      tgCalls.push({ body: JSON.parse(String(init?.body)) as Record<string, unknown> });
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    const summary = await runPatrol(env, cf, tg, { now: new Date("2026-12-24T15:16:00Z") });
    expect(summary.alertsTriggered).toBe(1);

    const alertText = String(tgCalls[0]?.body.text);
    expect(alertText).toContain("Domain Anomaly [Escalate]: example.uk");
    expect(alertText).toContain("api.example.uk");
    expect(alertText).toContain("🔓 No Access");
    expect(alertText).toContain("5xx: <b>340</b>");
    expect(alertText).toContain("ongoing");
    expect(alertText).toContain("Consider enabling Under Attack Mode");

    const markup = tgCalls[0]?.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    const buttonTexts = markup.inline_keyboard.flat().map((b) => b.text);
    expect(buttonTexts).toContain("🛡️ Enable Under Attack");
    expect(buttonTexts).toContain("🔍 Refresh Top IPs");
    expect(buttonTexts.some((t) => t.includes("🚫 Block 203.0.113.55"))).toBe(true);
  });

  it("falls back to basic host+country breakdown when path/minute GraphQL query fails", async () => {
    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", (async (_url, init) => {
      const payload = JSON.parse(String(init?.body)) as { query: string };
      if (payload.query.includes("ZoneAnomalyBreakdown(")) {
        return Response.json({ errors: [{ message: "Field clientRequestPath unavailable" }] });
      }
      return Response.json({
        data: {
          viewer: {
            zones: [
              {
                byHostStatus: [
                  {
                    count: 500,
                    dimensions: {
                      clientRequestHTTPHost: "app.example.uk",
                      edgeResponseStatus: 200,
                    },
                  },
                ],
                byCountry: [{ count: 500, dimensions: { clientCountryName: "GB" } }],
              },
            ],
          },
        },
      });
    }) as typeof fetch);

    const res = await cf.queryZoneBreakdown(
      "zone_1",
      "2026-12-24T15:11:00Z",
      "2026-12-24T15:16:00Z",
    );
    expect(res.partial).toBe(true);
    expect(res.topHosts[0]?.host).toBe("app.example.uk");
    expect(res.topCountries[0]?.country).toBe("GB");
    expect(res.uniquePathCount).toBeNull();
  });
});

describe("Telegram commands /status, /check, /top remain functional", () => {
  it("handles /status, /check, and /top <domain> end-to-end", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv);
    const tgSent: Array<Record<string, unknown>> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [
            {
              id: "zone_ex",
              name: "example.uk",
              status: "active",
              plan: { name: "Free" },
            },
          ],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/workers/scripts")) {
        return Response.json({ success: true, result: [{ id: "cf-sentinel" }, { id: "my-api" }] });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/access/apps")) {
        return Response.json({
          success: true,
          result: [{ type: "self_hosted", domain: "beszel.example.uk" }],
          result_info: { page: 1, total_pages: 1 },
        });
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
                      { count: 42, dimensions: { edgeResponseStatus: 200 } },
                      { count: 10, dimensions: { edgeResponseStatus: 302 } },
                    ],
                    firewallEventsAdaptive: [],
                  },
                ],
              },
            },
          });
        }
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: 42,
                        dimensions: {
                          clientRequestHTTPHost: "example.uk",
                          edgeResponseStatus: 200,
                        },
                      },
                      {
                        count: 10,
                        dimensions: {
                          clientRequestHTTPHost: "beszel.example.uk",
                          edgeResponseStatus: 302,
                        },
                      },
                    ],
                    byCountry: [{ count: 52, dimensions: { clientCountryName: "GB" } }],
                    byPath: [{ count: 42, dimensions: { clientRequestPath: "/" } }],
                    byMinute: [
                      { count: 52, dimensions: { datetimeMinute: "2026-12-24T15:15:00Z" } },
                    ],
                  },
                ],
              },
            },
          });
        }
        return Response.json({
          data: {
            viewer: {
              accounts: [
                {
                  workersInvocationsAdaptive: [
                    {
                      dimensions: { scriptName: "my-api" },
                      sum: { requests: 120, errors: 0, subrequests: 5 },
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

    const tgFetch: typeof fetch = (async (_url, init) => {
      tgSent.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    async function sendCmd(updateId: number, text: string): Promise<void> {
      const c = makeCtx();
      const res = await handleTelegramWebhook(
        new Request("https://sentinel.test/webhook/telegram", {
          method: "POST",
          headers: { "X-Telegram-Bot-Api-Secret-Token": "tg_secret_xyz" },
          body: JSON.stringify({
            update_id: updateId,
            message: {
              message_id: updateId,
              from: { id: 111222 },
              chat: { id: 999001 },
              text,
            },
          }),
        }),
        env,
        cf,
        tg,
        c.ctx,
      );
      expect(res.status).toBe(200);
      await c.flush();
    }

    await sendCmd(10, "/status");
    expect(String(tgSent[0]?.text)).toContain("CF-Sentinel Account Status");
    expect(String(tgSent[0]?.text)).toContain("example.uk");

    await sendCmd(11, "/check");
    expect(String(tgSent[1]?.text)).toContain("Patrol Clear");

    await sendCmd(12, "/top example.uk");
    expect(String(tgSent[2]?.text)).toContain("Zone Traffic & Top IPs (Last 1h): example.uk");
    expect(String(tgSent[2]?.text)).toContain("beszel.example.uk");
    expect(String(tgSent[2]?.text)).toContain("🔒 Access (API)");
  });
});

describe("Subsided scanner-probe 5xx triage & fail-safe rules", () => {
  function makeWordPressScannerPaths(): Array<{
    count: number;
    dimensions: { clientRequestPath: string };
  }> {
    // 105 unique WordPress/PHP webshell probe paths summing to 197 requests
    const fixed = [
      { path: "/moon.php", count: 5 },
      { path: "/wp-includes/js/", count: 4 },
      { path: "/01.php", count: 4 },
      { path: "/wp-login.php", count: 3 },
      { path: "/xmlrpc.php", count: 3 },
    ];
    // Remaining 100 paths: 78 with count=2, 22 with count=1 -> 156 + 22 = 178 (+ 19 = 197)
    const rest = Array.from({ length: 100 }, (_, idx) => ({
      path:
        idx % 3 === 0
          ? `/wp-content/plugins/probe-${idx}.php`
          : idx % 3 === 1
            ? `/wp-includes/js/probe-${idx}/`
            : `/shell-${idx}.php`,
      count: idx < 78 ? 2 : 1,
    }));
    return [...fixed, ...rest].map((p) => ({
      count: p.count,
      dimensions: { clientRequestPath: p.path },
    }));
  }

  it("classifies scanner/webshell/CMS probe paths with high precision and spares normal routes", () => {
    for (const probe of [
      "/moon.php",
      "/01.php",
      "/wp-includes/js/",
      "/wp-admin/install.php",
      "/wp-login.php",
      "/wordpress/",
      "/xmlrpc.php",
      "/.env",
      "/.env.production",
      "/.git/config",
      "/phpmyadmin/",
      "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    ]) {
      expect(isScannerProbePath(probe), probe).toBe(true);
    }

    for (const normal of [
      "/",
      "/index.html",
      "/about",
      "/api/v1/orders",
      "/assets/app.js",
      "/blog/why-i-left-wordpress",
      "/docs/wordpress-migration",
      "/.well-known/acme-challenge/token123",
      "/.well-known/security.txt",
    ]) {
      expect(isScannerProbePath(normal), normal).toBe(false);
    }
  });

  it("2026-12-31 incident fixture (197 req, 134x404, 63x504, 0x2xx, subsided, 105 scanner paths) downgrades to Review and hides Under Attack button", async () => {
    const kv = new MemoryKV();
    const env = makeEnv(kv, {
      ZONE_REQ_THRESHOLD: "1000",
      ZONE_5XX_THRESHOLD: "50",
      ZONE_WAF_THRESHOLD: "50",
    });
    const tgCalls: Array<{ body: Record<string, unknown> }> = [];

    const cfFetch: typeof fetch = (async (url, init) => {
      const u = String(url);
      if (u.includes("/zones?")) {
        return Response.json({
          success: true,
          result: [
            {
              id: "zone_ex",
              name: "example.uk",
              status: "active",
              plan: { name: "Free" },
            },
          ],
          result_info: { page: 1, total_pages: 1 },
        });
      }
      if (u.includes("/settings/security_level")) {
        return Response.json({ success: true, result: { value: "medium" } });
      }
      if (u.includes("/access/apps")) {
        return new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10000, message: "Authentication error" }],
          }),
          { status: 403 },
        );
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
                      { count: 134, dimensions: { edgeResponseStatus: 404 } },
                      { count: 63, dimensions: { edgeResponseStatus: 504 } },
                    ],
                    firewallEventsAdaptive: [],
                  },
                ],
              },
            },
          });
        }
        if (payload.query.includes("ZoneAnomalyBreakdown")) {
          return Response.json({
            data: {
              viewer: {
                zones: [
                  {
                    byHostStatus: [
                      {
                        count: 134,
                        dimensions: {
                          clientRequestHTTPHost: "example.uk",
                          edgeResponseStatus: 404,
                        },
                      },
                      {
                        count: 63,
                        dimensions: {
                          clientRequestHTTPHost: "example.uk",
                          edgeResponseStatus: 504,
                        },
                      },
                    ],
                    byCountry: [{ count: 197, dimensions: { clientCountryName: "US" } }],
                    byPath: makeWordPressScannerPaths(),
                    byMinute: [
                      { count: 197, dimensions: { datetimeMinute: "2026-12-31T08:12:00Z" } },
                    ],
                  },
                ],
              },
            },
          });
        }
        return Response.json({
          data: { viewer: { accounts: [{ workersInvocationsAdaptive: [] }] } },
        });
      }
      throw new Error(`Unexpected CF URL: ${u}`);
    }) as typeof fetch;

    const tgFetch: typeof fetch = (async (_url, init) => {
      tgCalls.push({ body: JSON.parse(String(init?.body)) as Record<string, unknown> });
      return Response.json({ ok: true });
    }) as typeof fetch;

    const cf = new CloudflareClient("acc_test_123", "cf_tok_test", cfFetch);
    const tg = new TelegramClient("tg_bot_test", tgFetch);

    const summary = await runPatrol(env, cf, tg, { now: new Date("2026-12-31T08:16:00Z") });
    expect(summary.alertsTriggered).toBe(1);
    expect(summary.errors).toEqual([]);

    const alertText = String(tgCalls[0]?.body.text);
    expect(alertText).toContain("Domain Anomaly [Review]: example.uk");
    expect(alertText).toContain("5xx: <b>63</b>");
    expect(alertText).toContain("2xx: <b>0</b>");
    expect(alertText).toContain("subsided");
    expect(alertText).toContain("105 unique · dispersed scanner probes");
    expect(alertText).toContain("subsided scanner probe (no 2xx responses)");
    expect(alertText).toContain("No need to enable Under Attack Mode or block IPs");

    const markup = tgCalls[0]?.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    const buttonTexts = markup.inline_keyboard.flat().map((b) => b.text);
    expect(buttonTexts).toContain("🔍 Refresh Top IPs");
    expect(buttonTexts.some((t) => t.includes("Enable Under Attack"))).toBe(false);
  });

  it("retains Escalate for the same scanner 5xx volume when burst is sustained/active", () => {
    const cfg = parseConfig(
      makeEnv(undefined, { ZONE_REQ_THRESHOLD: "1000", ZONE_5XX_THRESHOLD: "50" }),
    );
    const assessment = assessZoneAnomaly({
      metrics: {
        requests: 197,
        status2xx: 0,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 134,
        status5xx: 63,
        wafEvents: 0,
        topIps: [],
      },
      breakdown: {
        topHosts: [
          {
            host: "example.uk",
            requests: 197,
            status2xx: 0,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 134,
            status5xx: 63,
          },
        ],
        topCountries: [{ country: "US", requests: 197 }],
        topPaths: [{ path: "/moon.php", requests: 5 }],
        uniquePathCount: 105,
        uniquePathsTruncated: false,
        pathSummary: { analyzedRequests: 197, scannerRequests: 197, normalRequests: 0 },
        minuteBuckets: [
          { minute: "2026-12-31T08:14:00Z", requests: 90 },
          { minute: "2026-12-31T08:15:00Z", requests: 107 },
        ],
      },
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });

    expect(assessment.trend.ongoing).toBe(true);
    expect(assessment.level).toBe("under_attack");
    expect(assessment.showUnderAttackButton).toBe(true);
  });

  it("retains Escalate when normal (non-scanner) paths produce 5xx even if burst subsided", () => {
    const cfg = parseConfig(
      makeEnv(undefined, { ZONE_REQ_THRESHOLD: "1000", ZONE_5XX_THRESHOLD: "50" }),
    );
    const assessment = assessZoneAnomaly({
      metrics: {
        requests: 197,
        status2xx: 0,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 134,
        status5xx: 63,
        wafEvents: 0,
        topIps: [],
      },
      breakdown: {
        topHosts: [
          {
            host: "example.uk",
            requests: 197,
            status2xx: 0,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 134,
            status5xx: 63,
          },
        ],
        topCountries: [{ country: "GB", requests: 197 }],
        topPaths: [
          { path: "/api/orders", requests: 120 },
          { path: "/checkout", requests: 77 },
        ],
        uniquePathCount: 2,
        uniquePathsTruncated: false,
        pathSummary: { analyzedRequests: 197, scannerRequests: 0, normalRequests: 197 },
        minuteBuckets: [{ minute: "2026-12-31T08:12:00Z", requests: 197 }],
      },
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });

    expect(assessment.trend.ongoing).toBe(false);
    expect(assessment.level).toBe("under_attack");
    expect(assessment.showUnderAttackButton).toBe(true);
  });

  it("retains Escalate when sensitive/scanner paths return any 2xx (with or without 5xx)", () => {
    const cfg = parseConfig(
      makeEnv(undefined, {
        ZONE_REQ_THRESHOLD: "1000",
        ZONE_5XX_THRESHOLD: "50",
        ZONE_WAF_THRESHOLD: "50",
      }),
    );
    const baseBreakdown = {
      topHosts: [
        {
          host: "example.uk",
          requests: 197,
          status2xx: 4,
          status301: 0,
          status302: 0,
          status3xx: 0,
          status4xx: 130,
          status5xx: 63,
        },
      ],
      topCountries: [{ country: "US", requests: 197 }],
      topPaths: [
        { path: "/.env", requests: 100 },
        { path: "/moon.php", requests: 97 },
      ],
      uniquePathCount: 2,
      uniquePathsTruncated: false,
      pathSummary: { analyzedRequests: 197, scannerRequests: 197, normalRequests: 0 },
      minuteBuckets: [{ minute: "2026-12-31T08:12:00Z", requests: 197 }],
    };

    const with5xx = assessZoneAnomaly({
      metrics: {
        requests: 197,
        status2xx: 4,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 130,
        status5xx: 63,
        wafEvents: 0,
        topIps: [],
      },
      breakdown: baseBreakdown,
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(with5xx.level).toBe("under_attack");
    expect(with5xx.showUnderAttackButton).toBe(true);
    expect(with5xx.guidance).toContain("2xx responses on scanner/sensitive paths (4)");

    // Even with 0 5xx (e.g. WAF-triggered subsided scan), 2xx on sensitive paths must still escalate
    const without5xx = assessZoneAnomaly({
      metrics: {
        requests: 197,
        status2xx: 3,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 194,
        status5xx: 0,
        wafEvents: 60,
        topIps: [],
      },
      breakdown: baseBreakdown,
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(without5xx.level).toBe("under_attack");
    expect(without5xx.showUnderAttackButton).toBe(true);
  });

  it("fails safe to Escalate when path data is missing/sparse or attack magnitude is clearly high", () => {
    const cfg = parseConfig(
      makeEnv(undefined, { ZONE_REQ_THRESHOLD: "1000", ZONE_5XX_THRESHOLD: "50" }),
    );
    const baseMetrics = {
      requests: 197,
      status2xx: 0,
      status301: 0,
      status302: 0,
      status3xx: 0,
      status4xx: 134,
      status5xx: 63,
      wafEvents: 0,
      topIps: [],
    };

    // 1. Missing breakdown completely -> fail-safe Escalate
    const noBreakdown = assessZoneAnomaly({
      metrics: baseMetrics,
      breakdown: null,
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(noBreakdown.level).toBe("under_attack");
    expect(noBreakdown.showUnderAttackButton).toBe(true);

    // 2. Partial breakdown (paths unavailable) -> fail-safe Escalate
    const partialBreakdown = assessZoneAnomaly({
      metrics: baseMetrics,
      breakdown: {
        topHosts: [
          {
            host: "example.uk",
            requests: 197,
            status2xx: 0,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 134,
            status5xx: 63,
          },
        ],
        topCountries: [{ country: "US", requests: 197 }],
        topPaths: [],
        uniquePathCount: null,
        uniquePathsTruncated: false,
        minuteBuckets: [{ minute: "2026-12-31T08:12:00Z", requests: 197 }],
        partial: true,
      },
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(partialBreakdown.level).toBe("under_attack");

    // 3. Low path coverage (<60% of requests analyzed) -> fail-safe Escalate
    const sparsePaths = assessZoneAnomaly({
      metrics: baseMetrics,
      breakdown: {
        topHosts: [
          {
            host: "example.uk",
            requests: 197,
            status2xx: 0,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 134,
            status5xx: 63,
          },
        ],
        topCountries: [{ country: "US", requests: 197 }],
        topPaths: [{ path: "/moon.php", requests: 15 }],
        uniquePathCount: 200,
        uniquePathsTruncated: true,
        pathSummary: { analyzedRequests: 50, scannerRequests: 50, normalRequests: 0 },
        minuteBuckets: [{ minute: "2026-12-31T08:12:00Z", requests: 197 }],
      },
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(sparsePaths.level).toBe("under_attack");

    // 4. High attack magnitude (250x 5xx >= 4x threshold) -> stays Escalate even if subsided scanner
    const highVolume = assessZoneAnomaly({
      metrics: {
        ...baseMetrics,
        requests: 400,
        status4xx: 150,
        status5xx: 250,
      },
      breakdown: {
        topHosts: [
          {
            host: "example.uk",
            requests: 400,
            status2xx: 0,
            status301: 0,
            status302: 0,
            status3xx: 0,
            status4xx: 150,
            status5xx: 250,
          },
        ],
        topCountries: [{ country: "US", requests: 400 }],
        topPaths: [{ path: "/moon.php", requests: 400 }],
        uniquePathCount: 1,
        uniquePathsTruncated: false,
        pathSummary: { analyzedRequests: 400, scannerRequests: 400, normalRequests: 0 },
        minuteBuckets: [{ minute: "2026-12-31T08:12:00Z", requests: 400 }],
      },
      accessLookup: { status: "ok", hostPatterns: new Set() },
      config: cfg,
      escalated: false,
      windowEndMs: Date.parse("2026-12-31T08:16:00Z"),
    });
    expect(highVolume.level).toBe("under_attack");
    expect(highVolume.showUnderAttackButton).toBe(true);
  });
});
