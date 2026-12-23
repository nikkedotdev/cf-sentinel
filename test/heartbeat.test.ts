import { afterEach, describe, expect, it, vi } from "vitest";
import { heartbeatResponse, heartbeatStatus, scheduledPatrol } from "../src/heartbeat.ts";
import worker from "../src/index.ts";
import type { Env, PatrolSummary } from "../src/types.ts";

const start = Date.UTC(2026, 11, 23);
const step = 900_000;
function setup() {
  const rows = new Map<string, { value: string; metadata?: unknown }>();
  const env = {
    SENTINEL_KV: {
      get: async (key: string) => rows.get(key)?.value ?? null,
      put: async (key: string, value: string, opts?: { metadata?: unknown }) => {
        rows.set(key, { value, metadata: opts?.metadata });
      },
    },
  } as unknown as Env & { SENTINEL_KV: KVNamespace };
  vi.useFakeTimers();
  async function record(i: number, errors: string[] = []) {
    vi.setSystemTime(start + i * step + 1000);
    await scheduledPatrol(env, start + i * step, async () => ({ errors }) as PatrolSummary);
  }
  return { env, record };
}
afterEach(() => {
  vi.useRealTimers();
});
describe("scheduled heartbeat", () => {
  it("runs all 288 patrols but writes only 96 heartbeats per day", async () => {
    const { env } = setup();
    const put = vi.spyOn(env.SENTINEL_KV, "put");
    const patrol = vi.fn(async () => ({ errors: [] }) as unknown as PatrolSummary);
    for (let i = 0; i < 288; i++) {
      const t = start + i * 300_000;
      vi.setSystemTime(t + 500);
      await scheduledPatrol(env, t, patrol);
      expect(put).toHaveBeenCalledTimes(1 + Math.floor(i / 3));
    }
    expect(patrol).toHaveBeenCalledTimes(288);
    expect(await heartbeatStatus(env, Date.now())).toContain("96/96 (100.0%)");
  });
  it("reads legacy freshness until the first sample and skips duplicate writes", async () => {
    const { env, record } = setup();
    const kv = env.SENTINEL_KV;
    await kv.put("heartbeat:v1:last", String(start));
    expect((await heartbeatResponse(env, start + step)).status).toBe(200);
    const put = vi.spyOn(kv, "put");
    await record(1, ["error"]);
    await record(1);
    expect(put).toHaveBeenCalledTimes(1);
    expect((await heartbeatResponse(env, start + 1_200_000)).status).toBe(503);
    expect(await heartbeatStatus(env, start + 2 * step + 300_000)).toContain(
      "failed 1 · missing 1",
    );
  });
  it("fails closed before first success, at 20 minutes and without KV", async () => {
    const { env, record } = setup();
    expect((await heartbeatResponse(env)).status).toBe(503);
    await record(0);
    expect((await heartbeatResponse(env, start + 1_200_000 + 999)).status).toBe(200);
    expect((await heartbeatResponse(env, start + 1_200_000 + 1000)).status).toBe(503);
    expect((await heartbeatResponse({} as Env)).status).toBe(503);
  });
  it("counts missing and failed slots separately, without refreshing last success", async () => {
    const { env, record } = setup();
    await record(0);
    await record(0);
    await record(2, ["partial"]);
    await expect(
      scheduledPatrol(env, start + 3 * step, async () => {
        throw Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect(await heartbeatStatus(env, start + 4 * step)).toContain(
      "1/4 (25.0%) · failed 2 · missing 1",
    );
    expect((await heartbeatResponse(env, start + 4 * step)).status).toBe(503);
    await record(4);
    expect((await heartbeatResponse(env)).status).toBe(200);
  });
  it("ignores pre-installation time and caps at 96 slots", async () => {
    const { env, record } = setup();
    await record(0);
    expect(await heartbeatStatus(env, start + step)).toContain("1/1 (100.0%)");
    await record(96);
    expect(await heartbeatStatus(env, start + 96 * step)).toContain("1/96");
  });
  it("keeps liveness separate and exposes no timing data", async () => {
    const { env, record } = setup();
    const get = (path: string) =>
      worker.fetch(new Request(`https://example.org${path}`), env, {} as ExecutionContext);
    expect((await get("/health")).status).toBe(200);
    expect((await get("/health/cron")).status).toBe(503);
    await record(1);
    const res = await get("/health/cron");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.text()).toBe("OK");
  });
});
