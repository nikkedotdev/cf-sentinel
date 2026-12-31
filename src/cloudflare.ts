import {
  type AccessAppsLookupResult,
  type CountryBreakdown,
  type HostBreakdown,
  type MinuteBucket,
  type PathBreakdown,
  type PathTrafficSummary,
  type TopAttackerIp,
  type WorkerWindowMetrics,
  type ZoneInfo,
  type ZoneTrafficBreakdown,
  type ZoneWindowMetrics,
  classifyPathTraffic,
  extractAccessHostPattern,
} from "./types.ts";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";
const CF_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql";
const PATH_QUERY_LIMIT = 200;
const NON_HTTP_ACCESS_APP_TYPES = new Set([
  "bookmark",
  "saas",
  "app_launcher",
  "dash_sso",
  "warp",
  "infrastructure",
  "rdp",
  "ssh",
  "vnc",
  "biso",
]);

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
    let status2xx = 0;
    let status301 = 0;
    let status302 = 0;
    let status3xx = 0;
    let status4xx = 0;
    let status5xx = 0;

    for (const row of zoneData?.httpRequestsAdaptiveGroups ?? []) {
      const count = row.count ?? 0;
      const status = row.dimensions?.edgeResponseStatus ?? 0;
      requests += count;
      if (status >= 200 && status < 300) status2xx += count;
      if (status === 301) status301 += count;
      if (status === 302) status302 += count;
      if (status >= 300 && status < 400) status3xx += count;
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
      status2xx,
      status301,
      status302,
      status3xx,
      status4xx,
      status5xx,
      wafEvents: fwEvents.length,
      topIps,
    };
  }

  /**
   * Fetches rich anomaly context (top hosts + per-host statuses, top countries,
   * top/unique paths, and per-minute trend) only when an alert triggers or /top is invoked.
   * Falls back to host + country breakdown if path/minute dimensions are restricted.
   */
  async queryZoneBreakdown(
    zoneId: string,
    sinceIso: string,
    untilIso: string,
  ): Promise<ZoneTrafficBreakdown> {
    interface HostStatusRow {
      count: number;
      dimensions: { clientRequestHTTPHost?: string; edgeResponseStatus?: number };
    }
    interface CountryRow {
      count: number;
      dimensions: { clientCountryName?: string };
    }
    interface PathRow {
      count: number;
      dimensions: { clientRequestPath?: string };
    }
    interface MinuteRow {
      count: number;
      dimensions: { datetimeMinute?: string };
    }
    interface BreakdownGqlResp {
      viewer: {
        zones: Array<{
          byHostStatus?: HostStatusRow[];
          byCountry?: CountryRow[];
          byPath?: PathRow[];
          byMinute?: MinuteRow[];
        }>;
      };
    }

    const fullQuery = `
      query ZoneAnomalyBreakdown($zoneTag: String!, $since: Time!, $until: Time!, $pathLimit: Int!) {
        viewer {
          zones(filter: { zoneTag: $zoneTag }) {
            byHostStatus: httpRequestsAdaptiveGroups(
              limit: 100
              orderBy: [count_DESC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                clientRequestHTTPHost
                edgeResponseStatus
              }
            }
            byCountry: httpRequestsAdaptiveGroups(
              limit: 20
              orderBy: [count_DESC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                clientCountryName
              }
            }
            byPath: httpRequestsAdaptiveGroups(
              limit: $pathLimit
              orderBy: [count_DESC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                clientRequestPath
              }
            }
            byMinute: httpRequestsAdaptiveGroups(
              limit: 65
              orderBy: [datetimeMinute_ASC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                datetimeMinute
              }
            }
          }
        }
      }
    `;

    const basicQuery = `
      query ZoneAnomalyBreakdownBasic($zoneTag: String!, $since: Time!, $until: Time!) {
        viewer {
          zones(filter: { zoneTag: $zoneTag }) {
            byHostStatus: httpRequestsAdaptiveGroups(
              limit: 100
              orderBy: [count_DESC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                clientRequestHTTPHost
                edgeResponseStatus
              }
            }
            byCountry: httpRequestsAdaptiveGroups(
              limit: 20
              orderBy: [count_DESC]
              filter: { datetime_geq: $since, datetime_leq: $until }
            ) {
              count
              dimensions {
                clientCountryName
              }
            }
          }
        }
      }
    `;

    let partial = false;
    let zoneData: BreakdownGqlResp["viewer"]["zones"][number] | undefined;

    try {
      const data = await this.graphql<BreakdownGqlResp>(fullQuery, {
        zoneTag: zoneId,
        since: sinceIso,
        until: untilIso,
        pathLimit: PATH_QUERY_LIMIT,
      });
      zoneData = data.viewer.zones[0];
    } catch {
      partial = true;
      const data = await this.graphql<BreakdownGqlResp>(basicQuery, {
        zoneTag: zoneId,
        since: sinceIso,
        until: untilIso,
      });
      zoneData = data.viewer.zones[0];
    }

    const hostMap = new Map<string, HostBreakdown>();
    for (const row of zoneData?.byHostStatus ?? []) {
      const host = row.dimensions?.clientRequestHTTPHost?.trim().toLowerCase() || "(unknown)";
      const count = row.count ?? 0;
      const status = row.dimensions?.edgeResponseStatus ?? 0;
      const entry = hostMap.get(host) ?? {
        host,
        requests: 0,
        status2xx: 0,
        status301: 0,
        status302: 0,
        status3xx: 0,
        status4xx: 0,
        status5xx: 0,
      };
      entry.requests += count;
      if (status >= 200 && status < 300) entry.status2xx += count;
      if (status === 301) entry.status301 += count;
      if (status === 302) entry.status302 += count;
      if (status >= 300 && status < 400) entry.status3xx += count;
      if (status >= 400 && status < 500) entry.status4xx += count;
      if (status >= 500 && status < 600) entry.status5xx += count;
      hostMap.set(host, entry);
    }

    const countryMap = new Map<string, number>();
    for (const row of zoneData?.byCountry ?? []) {
      const country = row.dimensions?.clientCountryName?.trim() || "??";
      countryMap.set(country, (countryMap.get(country) ?? 0) + (row.count ?? 0));
    }

    const topHosts: HostBreakdown[] = [...hostMap.values()]
      .sort((a, b) => b.requests - a.requests)
      .slice(0, 5);
    const topCountries: CountryBreakdown[] = [...countryMap.entries()]
      .map(([country, requests]) => ({ country, requests }))
      .sort((a, b) => b.requests - a.requests)
      .slice(0, 5);

    let topPaths: PathBreakdown[] = [];
    let uniquePathCount: number | null = null;
    let uniquePathsTruncated = false;
    let pathSummary: PathTrafficSummary | undefined;

    if (!partial && zoneData?.byPath) {
      const rawPaths = zoneData.byPath;
      const pathMap = new Map<string, number>();
      for (const row of rawPaths) {
        const path = row.dimensions?.clientRequestPath?.trim() || "/";
        pathMap.set(path, (pathMap.get(path) ?? 0) + (row.count ?? 0));
      }
      uniquePathCount = pathMap.size;
      uniquePathsTruncated = rawPaths.length >= PATH_QUERY_LIMIT;
      pathSummary = classifyPathTraffic(
        [...pathMap.entries()].map(([path, requests]) => ({ path, requests })),
      );
      topPaths = [...pathMap.entries()]
        .map(([path, requests]) => ({ path: path.slice(0, 60), requests }))
        .sort((a, b) => b.requests - a.requests)
        .slice(0, 5);
    }

    const minuteMap = new Map<string, number>();
    for (const row of zoneData?.byMinute ?? []) {
      const minute = row.dimensions?.datetimeMinute?.trim();
      if (!minute) continue;
      minuteMap.set(minute, (minuteMap.get(minute) ?? 0) + (row.count ?? 0));
    }
    const minuteBuckets: MinuteBucket[] = [...minuteMap.entries()]
      .map(([minute, requests]) => ({ minute, requests }))
      .sort((a, b) => a.minute.localeCompare(b.minute));

    return {
      topHosts,
      topCountries,
      topPaths,
      uniquePathCount,
      uniquePathsTruncated,
      minuteBuckets,
      pathSummary,
      partial,
    };
  }

  /**
   * Auto-detects hostnames protected by Cloudflare Access (Zero Trust) apps.
   * Requires Account "Access: Apps and Policies: Read" (Zero Trust: Read) permission.
   * Never throws: reports "unauthorized" or "error" cleanly so callers can fall back
   * to ACCESS_PROTECTED_HOSTS config without guessing.
   */
  async listAccessAppHostnames(): Promise<AccessAppsLookupResult> {
    interface CfAccessApp {
      type?: string;
      domain?: string;
      self_hosted_domains?: string[];
      destinations?: Array<{ type?: string; uri?: string }>;
    }

    const hostPatterns = new Set<string>();
    let page = 1;

    try {
      while (page <= 10) {
        const res = await this.fetcher(
          `${CF_API_BASE}/accounts/${encodeURIComponent(this.accountId)}/access/apps?per_page=100&page=${page}`,
          {
            headers: {
              Authorization: `Bearer ${this.apiToken}`,
              "Content-Type": "application/json",
            },
          },
        );

        let json: CfApiEnvelope<CfAccessApp[]> | null = null;
        try {
          json = (await res.json()) as CfApiEnvelope<CfAccessApp[]>;
        } catch {
          json = null;
        }

        if (!res.ok || !json?.success) {
          const msg = json?.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`;
          const isAuthz =
            res.status === 401 ||
            res.status === 403 ||
            Boolean(
              json?.errors?.some(
                (e) =>
                  e.code === 10000 ||
                  /auth|permission|forbidden|not authorized|access denied/i.test(e.message),
              ),
            );
          return {
            status: isAuthz ? "unauthorized" : "error",
            hostPatterns: new Set(),
            error: msg,
          };
        }

        for (const app of json.result ?? []) {
          const appType = app.type?.toLowerCase();
          if (appType && NON_HTTP_ACCESS_APP_TYPES.has(appType)) continue;

          const candidates: string[] = [];
          if (app.domain) candidates.push(app.domain);
          for (const d of app.self_hosted_domains ?? []) candidates.push(d);
          for (const dest of app.destinations ?? []) {
            if ((!dest.type || dest.type === "public") && dest.uri) {
              candidates.push(dest.uri);
            }
          }

          for (const raw of candidates) {
            const pattern = extractAccessHostPattern(raw);
            if (pattern) hostPatterns.add(pattern);
          }
        }

        const totalPages = json.result_info?.total_pages ?? 1;
        if (page >= totalPages) break;
        page += 1;
      }

      return { status: "ok", hostPatterns };
    } catch (err) {
      return {
        status: "error",
        hostPatterns: new Set(),
        error: err instanceof Error ? err.message : String(err),
      };
    }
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
