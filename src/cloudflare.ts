import type { TopAttackerIp, WorkerWindowMetrics, ZoneInfo, ZoneWindowMetrics } from "./types.ts";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";
const CF_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql";

interface CfApiEnvelope<T> {
  success: boolean;
  result: T;
  result_info?: {
    page: number;
    total_pages: number;
  };
  errors?: Array<{ code?: number; message: string }>;
}

interface GraphQlEnvelope<T> {
  data?: T;
  errors?: Array<{ message: string }>;
}

export function detectIpTarget(raw: string): "ip" | "ip6" | null {
  const ip = raw.trim();
  if (!ip || ip.length > 45) return null;

  // Strict IPv4 check
  const v4Parts = ip.split(".");
  if (v4Parts.length === 4) {
    const validV4 = v4Parts.every((part) => {
      if (!/^\d{1,3}$/.test(part)) return false;
      if (part.length > 1 && part.startsWith("0")) return false;
      const n = Number(part);
      return n >= 0 && n <= 255;
    });
    return validV4 ? "ip" : null;
  }

  // Strict IPv6 check (standard hex groups, at most one "::" compression)
  if (!ip.includes(":") || ip.includes(":::")) return null;
  if ((ip.startsWith(":") && !ip.startsWith("::")) || (ip.endsWith(":") && !ip.endsWith("::"))) {
    return null;
  }
  const doubleColons = ip.split("::");
  if (doubleColons.length > 2) return null;
  const groups = ip.split(":").filter((g) => g.length > 0);
  if (doubleColons.length === 1 && groups.length !== 8) return null;
  if (doubleColons.length === 2 && groups.length >= 8) return null;
  if (groups.length === 0 && ip !== "::") return null;
  const validHex = groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  return validHex ? "ip6" : null;
}

export class CloudflareClient {
  constructor(
    private readonly accountId: string,
    private readonly apiToken: string,
    private readonly fetcher: typeof fetch = fetch.bind(globalThis),
  ) {}

  private async rest<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await this.fetcher(`${CF_API_BASE}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.apiToken}`,
        "Content-Type": "application/json",
        ...(init.headers ?? {}),
      },
    });

    const json = (await res.json()) as CfApiEnvelope<T>;
    if (!res.ok || !json.success) {
      const msg = json.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`;
      throw new Error(`Cloudflare API ${path} failed: ${msg}`);
    }
    return json.result;
  }

  private async graphql<T>(query: string, variables: Record<string, unknown>): Promise<T> {
    const res = await this.fetcher(CF_GRAPHQL_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query, variables }),
    });

    if (!res.ok) {
      throw new Error(`Cloudflare GraphQL HTTP ${res.status}`);
    }
    const json = (await res.json()) as GraphQlEnvelope<T>;
    if (json.errors?.length) {
      throw new Error(`Cloudflare GraphQL error: ${json.errors.map((e) => e.message).join("; ")}`);
    }
    if (!json.data) {
      throw new Error("Cloudflare GraphQL returned empty data");
    }
    return json.data;
  }

  async listActiveZones(): Promise<ZoneInfo[]> {
    const zones: ZoneInfo[] = [];
    let page = 1;

    while (page <= 10) {
      const res = await this.fetcher(
        `${CF_API_BASE}/zones?account.id=${encodeURIComponent(this.accountId)}&status=active&per_page=50&page=${page}`,
        {
          headers: {
            Authorization: `Bearer ${this.apiToken}`,
            "Content-Type": "application/json",
          },
        },
      );
      const json = (await res.json()) as CfApiEnvelope<
        Array<{ id: string; name: string; status: string; plan?: { name?: string } }>
      >;
      if (!res.ok || !json.success) {
        const msg = json.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`;
        throw new Error(`Cloudflare listActiveZones failed: ${msg}`);
      }
      for (const z of json.result) {
        zones.push({
          id: z.id,
          name: z.name,
          status: z.status,
          planName: z.plan?.name ?? "Unknown",
        });
      }
      const totalPages = json.result_info?.total_pages ?? 1;
      if (page >= totalPages) break;
      page += 1;
    }

    return zones;
  }

  async listWorkerScripts(): Promise<string[]> {
    const scripts = await this.rest<Array<{ id: string }>>(
      `/accounts/${encodeURIComponent(this.accountId)}/workers/scripts`,
    );
    return scripts.map((s) => s.id).sort();
  }

  async getZoneSecurityLevel(zoneId: string): Promise<string> {
    const res = await this.rest<{ value: string }>(
      `/zones/${encodeURIComponent(zoneId)}/settings/security_level`,
    );
    return res.value;
  }

  async setZoneSecurityLevel(zoneId: string, level: string): Promise<string> {
    const res = await this.rest<{ value: string }>(
      `/zones/${encodeURIComponent(zoneId)}/settings/security_level`,
      {
        method: "PATCH",
        body: JSON.stringify({ value: level }),
      },
    );
    return res.value;
  }

  async blockIpOnZone(
    zoneId: string,
    rawIp: string,
    notes: string,
  ): Promise<{ id: string; ip: string; target: "ip" | "ip6" }> {
    const target = detectIpTarget(rawIp);
    if (!target) {
      throw new Error(`Invalid IP address: ${rawIp}`);
    }
    const ip = rawIp.trim();
    const res = await this.rest<{ id: string }>(
      `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules`,
      {
        method: "POST",
        body: JSON.stringify({
          mode: "block",
          configuration: { target, value: ip },
          notes,
        }),
      },
    );
    return { id: res.id, ip, target };
  }

  async deleteZoneAccessRule(zoneId: string, ruleId: string): Promise<void> {
    await this.rest<{ id: string }>(
      `/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`,
      { method: "DELETE" },
    );
  }

  /**
   * Free-plan compatible zone telemetry:
   * - httpRequestsAdaptiveGroups for request volume and 4xx/5xx counts
   * - firewallEventsAdaptive (raw, available on Free plan) aggregated in-memory for top attacking IPs
   */
  async queryZoneMetrics(
    zoneId: string,
    sinceIso: string,
    untilIso: string,
    firewallLimit = 250,
  ): Promise<ZoneWindowMetrics> {
    const query = `
      query ZoneSecurityWindow($zoneTag: String!, $since: Time!, $until: Time!, $fwLimit: Int!) {
        viewer {
          zones(filter: { zoneTag: $zoneTag }) {
            httpRequestsAdaptiveGroups(
              limit: 100
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                edgeResponseStatus
              }
            }
            firewallEventsAdaptive(
              limit: $fwLimit
              filter: { datetime_geq: $since, datetime_leq: $until }
              orderBy: [datetime_DESC]
            ) {
              clientIP
              clientCountryName
              clientRequestPath
              action
            }
          }
        }
      }
    `;

    interface ZoneGqlResp {
      viewer: {
        zones: Array<{
          httpRequestsAdaptiveGroups: Array<{
            count: number;
            dimensions: { edgeResponseStatus: number };
          }>;
          firewallEventsAdaptive: Array<{
            clientIP: string;
            clientCountryName?: string;
            clientRequestPath?: string;
            action?: string;
          }>;
        }>;
      };
    }

    const data = await this.graphql<ZoneGqlResp>(query, {
      zoneTag: zoneId,
      since: sinceIso,
      until: untilIso,
      fwLimit: firewallLimit,
    });

    const zoneData = data.viewer.zones[0];
    let requests = 0;
    let status4xx = 0;
    let status5xx = 0;

    for (const row of zoneData?.httpRequestsAdaptiveGroups ?? []) {
      const count = row.count ?? 0;
      const status = row.dimensions?.edgeResponseStatus ?? 0;
      requests += count;
      if (status >= 400 && status < 500) status4xx += count;
      if (status >= 500 && status < 600) status5xx += count;
    }

    const fwEvents = zoneData?.firewallEventsAdaptive ?? [];
    const ipMap = new Map<string, TopAttackerIp>();

    for (const ev of fwEvents) {
      const ip = ev.clientIP?.trim();
      if (!ip) continue;
      const existing = ipMap.get(ip);
      if (existing) {
        existing.count += 1;
      } else {
        ipMap.set(ip, {
          ip,
          count: 1,
          country: ev.clientCountryName || "??",
          sampleAction: ev.action || "unknown",
          samplePath: (ev.clientRequestPath || "/").slice(0, 60),
        });
      }
    }

    const topIps = [...ipMap.values()].sort((a, b) => b.count - a.count).slice(0, 5);

    return {
      requests,
      status4xx,
      status5xx,
      wafEvents: fwEvents.length,
      topIps,
    };
  }

  async queryWorkerMetrics(sinceIso: string, untilIso: string): Promise<WorkerWindowMetrics[]> {
    const query = `
      query AccountWorkersWindow($accountTag: String!, $since: Time!, $until: Time!) {
        viewer {
          accounts(filter: { accountTag: $accountTag }) {
            workersInvocationsAdaptive(
              limit: 1000
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              dimensions {
                scriptName
              }
              sum {
                requests
                errors
                subrequests
              }
            }
          }
        }
      }
    `;

    interface WorkerGqlResp {
      viewer: {
        accounts: Array<{
          workersInvocationsAdaptive: Array<{
            dimensions: { scriptName: string };
            sum: { requests: number; errors: number; subrequests: number };
          }>;
        }>;
      };
    }

    const data = await this.graphql<WorkerGqlResp>(query, {
      accountTag: this.accountId,
      since: sinceIso,
      until: untilIso,
    });

    const rows = data.viewer.accounts[0]?.workersInvocationsAdaptive ?? [];
    const byScript = new Map<string, WorkerWindowMetrics>();

    for (const row of rows) {
      const name = row.dimensions?.scriptName;
      if (!name) continue;
      const existing = byScript.get(name);
      if (existing) {
        existing.requests += row.sum?.requests ?? 0;
        existing.errors += row.sum?.errors ?? 0;
        existing.subrequests += row.sum?.subrequests ?? 0;
      } else {
        byScript.set(name, {
          scriptName: name,
          requests: row.sum?.requests ?? 0,
          errors: row.sum?.errors ?? 0,
          subrequests: row.sum?.subrequests ?? 0,
        });
      }
    }

    return [...byScript.values()].sort((a, b) => b.requests - a.requests);
  }
}
