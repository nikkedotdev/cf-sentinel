import { afterEach, describe, expect, it, vi } from "vitest";
import { heartbeatResponse, heartbeatStatus, scheduledPatrol } from "../src/heartbeat.ts";
import worker from "../src/index.ts";
import type { Env, PatrolSummary } from "../src/types.ts";

const start = Date.UTC(2026, 11, 23);
const step = 300_000;
function setup() {
  const rows = new Map<string, { value: string; metadata?: unknown }>();
  const env = {
    SENTINEL_KV: {
      get: async (key: string) => rows.get(key)?.value ?? null,
      put: async (key: string, value: string, opts?: { metadata?: unknown }) => {
        rows.set(key, { value, metadata: opts?.metadata });
      },
      list: async ({ prefix }: { prefix: string }) => ({
        keys: [...rows]
          .filter(([k]) => k.startsWith(prefix))
          .map(([name, r]) => ({ name, metadata: r.metadata })),
      }),
    },
  } as unknown as Env;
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
  it("fails closed before first success, at 15 minutes and without KV", async () => {
    const { env, record } = setup();
    expect((await heartbeatResponse(env)).status).toBe(503);
    await record(0);
    expect((await heartbeatResponse(env, start + 3 * step + 999)).status).toBe(200);
    expect((await heartbeatResponse(env, start + 3 * step + 1000)).status).toBe(503);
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
  it("ignores pre-installation time and caps at 288 slots", async () => {
    const { env, record } = setup();
    await record(0);
    expect(await heartbeatStatus(env, start + step)).toContain("1/1 (100.0%)");
    await record(288);
    expect(await heartbeatStatus(env, start + 288 * step)).toContain("1/288");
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
