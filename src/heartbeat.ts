import type { Env, PatrolSummary } from "./types.ts";

const STEP = 300_000;
const DAY = 288;
const PREFIX = "heartbeat:v1:slot:";
const START = "heartbeat:v1:start";
const LAST = "heartbeat:v1:last";
const slot = (time: number) => Math.floor(time / STEP);
const fresh = (last: number, now: number) => last > 0 && last <= now && now - last < 3 * STEP;

// Each scheduled slot gets its own key. Never increment a shared counter in KV.
export async function scheduledPatrol(
  env: Env,
  scheduled: number,
  patrol: () => Promise<PatrolSummary>,
) {
  const kv = env.SENTINEL_KV;
  let ok = false;
  try {
    const result = await patrol();
    ok = result.errors.length === 0;
  } finally {
    if (kv) {
      const done = Date.now();
      const index = slot(scheduled);
      await kv.put(PREFIX + index, String(done), { expirationTtl: 26 * 3600, metadata: { ok } });
      if (!(await kv.get(START))) await kv.put(START, String(index));
      if (ok) await kv.put(LAST, String(done));
    }
  }
}

export async function heartbeatStatus(env: Env, now: number) {
  const kv = env.SENTINEL_KV;
  if (!kv) return "⚠️ Cron history unavailable (KV unbound)";
  try {
    const [start, last, history] = await Promise.all([
      kv.get(START),
      kv.get(LAST),
      kv.list<{ ok: boolean }>({ prefix: PREFIX }),
    ]);
    if (!start) return "⏳ Cron: awaiting first recorded patrol";
    const results = new Map(
      history.keys.map((k) => [Number(k.name.slice(PREFIX.length)), k.metadata?.ok]),
    );
    // Allow the current slot to finish before counting it as missing.
    const end = slot(now) - (results.has(slot(now)) ? 0 : 1);
    const first = Math.max(Number(start), end - DAY + 1);
    let good = 0;
    let bad = 0;
    let missing = 0;
    for (let i = first; i <= end; i++) {
      const result = results.get(i);
      if (result === true) good++;
      else if (result === false) bad++;
      else missing++;
    }
    const total = good + bad + missing;
    const time = Number(last);
    const label = time
      ? `${new Date(time).toISOString().slice(0, 19).replace("T", " ")} UTC`
      : "none";
    return [
      `${fresh(time, now) ? "🟢" : "🔴"} Cron · Last success: ${label}`,
      total
        ? `24h${total < DAY ? " (warming up)" : ""}: ${good}/${total} (${((100 * good) / total).toFixed(1)}%) · failed ${bad} · missing ${missing}`
        : "Awaiting first completed slot",
    ].join("\n");
  } catch {
    return "⚠️ Cron history unavailable";
  }
}

export async function heartbeatResponse(env: Env, now = Date.now()) {
  let healthy = false;
  try {
    healthy = fresh(Number(await env.SENTINEL_KV?.get(LAST)), now);
  } catch {
    /* Fail closed when KV is unavailable. */
  }
  return new Response(healthy ? "OK" : "Unavailable", {
    status: healthy ? 200 : 503,
    headers: { "Cache-Control": "no-store" },
  });
}
