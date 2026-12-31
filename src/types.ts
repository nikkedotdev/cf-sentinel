export interface Env {
  CLOUDFLARE_ACCOUNT_ID: string;
  CLOUDFLARE_API_TOKEN: string;
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
  ALLOWED_TELEGRAM_USER_IDS: string;
  TELEGRAM_WEBHOOK_SECRET: string;
  CF_WEBHOOK_SECRET: string;
  SENTINEL_KV?: KVNamespace;
  ZONE_REQ_THRESHOLD?: string;
  ZONE_5XX_THRESHOLD?: string;
  ZONE_WAF_THRESHOLD?: string;
  WORKER_REQ_THRESHOLD?: string;
  WORKER_ERROR_THRESHOLD?: string;
  WORKER_DAILY_QUOTA_WARN?: string;
  ALERT_COOLDOWN_SECONDS?: string;
  IGNORE_WORKER_NAMES?: string;
  ACCESS_PROTECTED_HOSTS?: string;
}

export interface SentinelConfig {
  zoneReqThreshold: number;
  zone5xxThreshold: number;
  zoneWafThreshold: number;
  workerReqThreshold: number;
  workerErrorThreshold: number;
  workerDailyQuotaWarn: number;
  alertCooldownSeconds: number;
  ignoreWorkerNames: Set<string>;
  accessProtectedHosts: Set<string>;
}

export interface ZoneInfo {
  id: string;
  name: string;
  status: string;
  planName: string;
}

export interface TopAttackerIp {
  ip: string;
  count: number;
  country: string;
  sampleAction: string;
  samplePath: string;
}

export interface ZoneWindowMetrics {
  requests: number;
  status2xx: number;
  status301: number;
  status302: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  wafEvents: number;
  topIps: TopAttackerIp[];
}

export interface HostBreakdown {
  host: string;
  requests: number;
  status2xx: number;
  status301: number;
  status302: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
}

export interface CountryBreakdown {
  country: string;
  requests: number;
}

export interface PathBreakdown {
  path: string;
  requests: number;
}

export interface PathTrafficSummary {
  analyzedRequests: number;
  scannerRequests: number;
  normalRequests: number;
}

export interface MinuteBucket {
  minute: string;
  requests: number;
}

export interface ZoneTrafficBreakdown {
  topHosts: HostBreakdown[];
  topCountries: CountryBreakdown[];
  topPaths: PathBreakdown[];
  uniquePathCount: number | null;
  uniquePathsTruncated: boolean;
  minuteBuckets: MinuteBucket[];
  pathSummary?: PathTrafficSummary;
  partial?: boolean;
}

export interface AccessAppsLookupResult {
  status: "ok" | "unauthorized" | "error";
  hostPatterns: Set<string>;
  error?: string;
}

export type HostAccessStatus =
  | "protected_api"
  | "protected_config"
  | "not_protected"
  | "unknown_no_permission"
  | "unknown_error";

export interface WorkerWindowMetrics {
  scriptName: string;
  requests: number;
  errors: number;
  subrequests: number;
}

export type PendingAction =
  | { type: "under_attack_on"; zoneId: string; zoneName: string }
  | { type: "under_attack_off"; zoneId: string; zoneName: string }
  | { type: "block_ip"; zoneId: string; zoneName: string; ip: string }
  | { type: "unblock_ip"; zoneId: string; zoneName: string; ip: string; ruleId: string }
  | { type: "refresh_top"; zoneId: string; zoneName: string };

export interface PatrolSummary {
  zonesScanned: number;
  workersScanned: number;
  dailyWorkerRequests: number;
  alertsTriggered: number;
  alertsSuppressed: number;
  errors: string[];
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

const HOST_PATTERN_RE =
  /^(\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

/**
 * Normalizes a host or Cloudflare Access domain/URI entry into a host-wide pattern
 * (e.g. "beszel.example.com" or "*.example.com"). Returns null for path-scoped entries
 * like "example.com/admin" so subpath apps are never mislabeled as host-wide protection.
 */
export function extractAccessHostPattern(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;

  const withoutScheme = trimmed.replace(/^https?:\/\//, "");
  const slashIdx = withoutScheme.indexOf("/");
  const hostAndPort = slashIdx === -1 ? withoutScheme : withoutScheme.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : withoutScheme.slice(slashIdx);

  if (pathPart && pathPart !== "/" && pathPart !== "/*") {
    return null;
  }

  const host = hostAndPort.replace(/:\d+$/, "");
  return HOST_PATTERN_RE.test(host) ? host : null;
}

export function matchesHostPattern(host: string, pattern: string): boolean {
  const normalizedHost = host.trim().toLowerCase();
  const normalizedPattern = pattern.trim().toLowerCase();
  if (!normalizedHost || !normalizedPattern) return false;
  if (normalizedHost === normalizedPattern) return true;
  if (normalizedPattern.startsWith("*.")) {
    const suffix = normalizedPattern.slice(1);
    return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
  }
  return false;
}

const SCANNER_PROBE_PATTERNS: readonly RegExp[] = [
  // PHP / legacy webshell, dynamic script, backup, and DB dump probes
  /\.(?:php[0-9]?|phtml|phar|asp|aspx|jsp|jspx|cgi|sql|bak|swp)(?:\/|$)/i,
  // WordPress / CMS probes (including directory probes without .php like /wp-includes/js/)
  /(?:^|\/)(?:wp-(?:admin|content|includes|login|config|cron|signup|trackback|comments|json)|xmlrpc\.php|wlwmanifest\.xml)(?:\/|$|\.)/i,
  /^\/(?:wordpress|blog\/wordpress|site\/wordpress)(?:\/|$)/i,
  // Sensitive dotfile / VCS / credential probes
  /(?:^|\/)\.(?:env(?:\.[a-z0-9_-]+)?|git(?:\/|$)|svn(?:\/|$)|hg(?:\/|$)|htaccess|htpasswd|aws(?:\/|$)|ssh(?:\/|$)|ds_store|dockerenv)/i,
  // Well-known automated scanner / exploit endpoints
  /(?:^|\/)(?:phpmyadmin|pma|myadmin|adminer|cgi-bin|boaform|hnap1|vendor\/phpunit|actuator\/(?:env|heapdump|gateway)|solr\/admin)(?:\/|$)/i,
];

/**
 * Conservative, high-precision detector for automated scanner / CMS / webshell / secret-file
 * probe paths. Normal application routes (/, /api/*, /assets/*, /blog/*) return false.
 */
export function isScannerProbePath(rawPath: string): boolean {
  const cleaned = rawPath.trim().split(/[?#]/, 1)[0]?.toLowerCase() ?? "";
  if (!cleaned) return false;
  return SCANNER_PROBE_PATTERNS.some((re) => re.test(cleaned));
}

export function classifyPathTraffic(
  entries: Iterable<{ path: string; requests: number }>,
): PathTrafficSummary {
  let analyzedRequests = 0;
  let scannerRequests = 0;
  let normalRequests = 0;

  for (const entry of entries) {
    const reqs = entry.requests > 0 ? entry.requests : 0;
    if (reqs === 0) continue;
    analyzedRequests += reqs;
    if (isScannerProbePath(entry.path)) {
      scannerRequests += reqs;
    } else {
      normalRequests += reqs;
    }
  }

  return { analyzedRequests, scannerRequests, normalRequests };
}

export function parseConfig(env: Env): SentinelConfig {
  const ignoreSet = new Set(
    (env.IGNORE_WORKER_NAMES ?? "cf-sentinel")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );

  const accessProtectedHosts = new Set<string>();
  for (const entry of (env.ACCESS_PROTECTED_HOSTS ?? "").split(",")) {
    const normalized = extractAccessHostPattern(entry);
    if (normalized) accessProtectedHosts.add(normalized);
  }

  return {
    zoneReqThreshold: parsePositiveInt(env.ZONE_REQ_THRESHOLD, 1000),
    zone5xxThreshold: parsePositiveInt(env.ZONE_5XX_THRESHOLD, 50),
    zoneWafThreshold: parsePositiveInt(env.ZONE_WAF_THRESHOLD, 50),
    workerReqThreshold: parsePositiveInt(env.WORKER_REQ_THRESHOLD, 2000),
    workerErrorThreshold: parsePositiveInt(env.WORKER_ERROR_THRESHOLD, 20),
    workerDailyQuotaWarn: parsePositiveInt(env.WORKER_DAILY_QUOTA_WARN, 80000),
    alertCooldownSeconds: parsePositiveInt(env.ALERT_COOLDOWN_SECONDS, 900),
    ignoreWorkerNames: ignoreSet,
    accessProtectedHosts,
  };
}

/**
 * Constant-time string comparison using SHA-256 digests to avoid leaking
 * either secret content or secret length via timing side channels.
 */
export async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}
