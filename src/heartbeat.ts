import type { Env, PatrolSummary } from "./types.ts";

const MINUTE = 60_000;
const STEP = 15 * MINUTE;
const DAY = 96;
const KEY = "heartbeat:v2";
const slot = (time: number) => Math.floor(time / STEP);
const fresh = (last: number, now: number) =>
  last > 0 && last <= now && now - last < STEP + 5 * MINUTE;

interface Snapshot {
  start: number;
  last: number;
  samples: Record<string, boolean>;
}

async function read(kv: KVNamespace): Promise<Snapshot | null> {
  const raw = await kv.get(KEY);
  return raw ? JSON.parse(raw) : null;
}

// v1 supplied a separate timestamp. Use it only until the first v2 snapshot.
async function legacyLast(kv: KVNamespace) {
  return Number(await kv.get("heartbeat:v1:last")) || 0;
}

export async function scheduledPatrol(
  env: Env,
  scheduled: number,
  patrol: () => Promise<PatrolSummary>,
) {
  const kv = env.SENTINEL_KV;
  // Sample by scheduled time, even when execution starts late.
  if (!kv || Math.floor(scheduled / MINUTE) % 15 !== 0) {
    await patrol();
    return;
  }
  let ok = false;
  try {
    const result = await patrol();
    ok = result.errors.length === 0;
  } finally {
    const done = Date.now();
    const index = slot(scheduled);
    const snapshot = (await read(kv)) ?? {
      start: index,
      last: ok ? 0 : await legacyLast(kv),
      samples: {},
    };
    if (index >= slot(done) - DAY + 1 && snapshot.samples[index] === undefined) {
      for (const key of Object.keys(snapshot.samples)) {
        if (Number(key) <= slot(done) - DAY) delete snapshot.samples[key];
      }
      snapshot.samples[index] = ok;
      if (ok) snapshot.last = done;
      await kv.put(KEY, JSON.stringify(snapshot));
    }
  }
}

export async function heartbeatStatus(env: Env, now: number) {
  const kv = env.SENTINEL_KV;
  if (!kv) return "⚠️ Cron history unavailable (KV unbound)";
  try {
    const snapshot = await read(kv);
    if (!snapshot) return "⏳ Cron: awaiting first 15-minute sample";
    const { start, last, samples } = snapshot;
    // Allow the current sample five minutes to complete before marking it missing.
    const end = slot(now) - (samples[slot(now)] === undefined && now % STEP < 5 * MINUTE ? 1 : 0);
    const first = Math.max(start, end - DAY + 1);
    let good = 0;
    let bad = 0;
    let missing = 0;
    for (let i = first; i <= end; i++) {
      const result = samples[i];
      if (result === true) good++;
      else if (result === false) bad++;
      else missing++;
    }
    const total = good + bad + missing;
    const time = last;
    const label = time
      ? `${new Date(time).toISOString().slice(0, 19).replace("T", " ")} UTC`
      : "none";
    return [
      `${fresh(time, now) ? "🟢" : "🔴"} Cron · Last successful sample: ${label}`,
      total
        ? `24h · 15m samples${total < DAY ? " (warming up)" : ""}: ${good}/${total} (${((100 * good) / total).toFixed(1)}%) · failed ${bad} · missing ${missing}`
        : "Awaiting first completed slot",
    ].join("\n");
  } catch {
    return "⚠️ Cron history unavailable";
  }
}

export async function heartbeatResponse(env: Env, now = Date.now()) {
  let healthy = false;
  try {
    const kv = env.SENTINEL_KV;
    if (kv) healthy = fresh((await read(kv))?.last ?? (await legacyLast(kv)), now);
  } catch {
    /* Fail closed when KV is unavailable. */
  }
  return new Response(healthy ? "OK" : "Unavailable", {
    status: healthy ? 200 : 503,
    headers: { "Cache-Control": "no-store" },
  });
}
