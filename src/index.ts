import { CloudflareClient } from "./cloudflare.ts";
import { handleCloudflareWebhook, handleTelegramWebhook } from "./handlers.ts";
import { heartbeatResponse, scheduledPatrol } from "./heartbeat.ts";
import { runPatrol } from "./monitor.ts";
import { TelegramClient } from "./telegram.ts";
import type { Env } from "./types.ts";

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/health/cron")
      return heartbeatResponse(env);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "cf-sentinel",
        kvBound: Boolean(env.SENTINEL_KV),
      });
    }

    if (request.method === "POST" && url.pathname === "/webhook/cloudflare") {
      const tg = new TelegramClient(env.TELEGRAM_BOT_TOKEN);
      return handleCloudflareWebhook(request, env, tg);
    }

    if (request.method === "POST" && url.pathname === "/webhook/telegram") {
      const cf = new CloudflareClient(env.CLOUDFLARE_ACCOUNT_ID, env.CLOUDFLARE_API_TOKEN);
      const tg = new TelegramClient(env.TELEGRAM_BOT_TOKEN);
      return handleTelegramWebhook(request, env, cf, tg, ctx);
    }

    return new Response("Not Found", { status: 404 });
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const cf = new CloudflareClient(env.CLOUDFLARE_ACCOUNT_ID, env.CLOUDFLARE_API_TOKEN);
    const tg = new TelegramClient(env.TELEGRAM_BOT_TOKEN);
    ctx.waitUntil(scheduledPatrol(env, controller.scheduledTime, () => runPatrol(env, cf, tg)));
  },
} satisfies ExportedHandler<Env>;
