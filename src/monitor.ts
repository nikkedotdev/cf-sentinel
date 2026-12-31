import type { CloudflareClient } from "./cloudflare.ts";
import { heartbeatStatus } from "./heartbeat.ts";
import { type InlineKeyboardButton, type TelegramClient, escapeHtml } from "./telegram.ts";
import {
  type AccessAppsLookupResult,
  type Env,
  type HostAccessStatus,
  type HostBreakdown,
  type MinuteBucket,
  type PatrolSummary,
  type PendingAction,
  type SentinelConfig,
  type TopAttackerIp,
  type ZoneInfo,
  type ZoneTrafficBreakdown,
  type ZoneWindowMetrics,
  classifyPathTraffic,
  matchesHostPattern,
  parseConfig,
} from "./types.ts";

const ACTION_TTL_SECONDS = 600;
const PREV_SECURITY_TTL_SECONDS = 60 * 60 * 24 * 30;

interface CooldownRecord {
  value: number;
  ts: number;
}

function randomActionId(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function storePendingAction(
  kv: KVNamespace | undefined,
  action: PendingAction,
): Promise<string | null> {
  if (!kv) return null;
  const id = randomActionId();
  await kv.put(`act:${id}`, JSON.stringify(action), { expirationTtl: ACTION_TTL_SECONDS });
  return id;
}

export async function readPendingAction(
  kv: KVNamespace | undefined,
  id: string,
): Promise<PendingAction | null> {
  if (!kv) return null;
  const raw = await kv.get(`act:${id}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PendingAction;
  } catch {
    return null;
  }
}

export async function deletePendingAction(kv: KVNamespace | undefined, id: string): Promise<void> {
  if (!kv) return;
  await kv.delete(`act:${id}`);
}

export async function savePreviousSecurityLevel(
  kv: KVNamespace | undefined,
  zoneId: string,
  level: string,
): Promise<void> {
  if (!kv || level === "under_attack") return;
  await kv.put(`prev_sec:${zoneId}`, level, { expirationTtl: PREV_SECURITY_TTL_SECONDS });
}

export async function getPreviousSecurityLevel(
  kv: KVNamespace | undefined,
  zoneId: string,
): Promise<string> {
  if (!kv) return "medium";
  return (await kv.get(`prev_sec:${zoneId}`)) || "medium";
}

export async function checkCooldown(
  kv: KVNamespace | undefined,
  key: string,
  currentValue: number,
  cooldownSeconds: number,
  nowMs: number,
): Promise<{ send: boolean; escalated: boolean }> {
  if (!kv) return { send: true, escalated: false };

  const kvKey = `cd:${key}`;
  const raw = await kv.get(kvKey);
  if (raw) {
    try {
      const prev = JSON.parse(raw) as CooldownRecord;
      // Suppress repeat alerts during cooldown unless severity doubles
      if (currentValue < Math.max(prev.value * 2, prev.value + 1)) {
        return { send: false, escalated: false };
      }
      await kv.put(kvKey, JSON.stringify({ value: currentValue, ts: nowMs }), {
        expirationTtl: cooldownSeconds,
      });
      return { send: true, escalated: true };
    } catch {
      // Corrupt cache entry: treat as expired
    }
  }

  await kv.put(kvKey, JSON.stringify({ value: currentValue, ts: nowMs }), {
    expirationTtl: cooldownSeconds,
  });
  return { send: true, escalated: false };
}

export type AlertRecommendation = "observe" | "investigate" | "under_attack";

export interface BurstTrendAssessment {
  ongoing: boolean | null;
  summary: string;
}

export interface ZoneTriageAssessment {
  level: AlertRecommendation;
  headline: string;
  guidance: string;
  showUnderAttackButton: boolean;
  showBlockIpButtons: boolean;
  scannerProbeDominated: boolean;
  redirectRatio: number;
  nonRedirectRequests: number;
  accessProtectedRatio: number;
  trend: BurstTrendAssessment;
  originImpacted: boolean;
  hostAccessMap: Map<string, HostAccessStatus>;
}

export function resolveHostAccessStatus(
  host: string,
  accessLookup: AccessAppsLookupResult,
  configPatterns: Set<string>,
): HostAccessStatus {
  const normalized = host.trim().toLowerCase();
  if (normalized && normalized !== "(unknown)") {
    for (const pattern of accessLookup.hostPatterns) {
      if (matchesHostPattern(normalized, pattern)) return "protected_api";
    }
    for (const pattern of configPatterns) {
      if (matchesHostPattern(normalized, pattern)) return "protected_config";
    }
  }
  if (accessLookup.status === "ok") return "not_protected";
  if (accessLookup.status === "unauthorized") return "unknown_no_permission";
  return "unknown_error";
}

export function formatAccessBadge(status: HostAccessStatus): string {
  switch (status) {
    case "protected_api":
      return "🔒 Access (API)";
    case "protected_config":
      return "🔒 Access (config)";
    case "not_protected":
      return "🔓 No Access";
    case "unknown_no_permission":
      return "❓ Access unknown (no API perm)";
    case "unknown_error":
      return "❓ Access unknown (API error)";
  }
}

export function assessBurstTrend(
  minuteBuckets: MinuteBucket[],
  windowEndMs: number,
  zoneReqThreshold: number,
): BurstTrendAssessment {
  if (minuteBuckets.length === 0) {
    return { ongoing: null, summary: "unavailable" };
  }

  let peak = 0;
  for (const b of minuteBuckets) {
    if (b.requests > peak) peak = b.requests;
  }

  const timeline = minuteBuckets
    .slice(-6)
    .map((b) => {
      const hhmm = b.minute.length >= 16 ? b.minute.slice(11, 16) : b.minute;
      return `${hhmm}: ${b.requests.toLocaleString("en-US")}`;
    })
    .join(" → ");

  // Allow 2.5 minutes for Cloudflare GraphQL Analytics ingestion lag on the latest partial minute
  const recentCutoffMs = windowEndMs - 2.5 * 60 * 1000;
  const recentBuckets = minuteBuckets.filter((b) => {
    const ts = Date.parse(b.minute);
    return Number.isFinite(ts) && ts >= recentCutoffMs;
  });

  if (recentBuckets.length === 0) {
    return { ongoing: false, summary: `subsided (${timeline}; inactive ≥2m)` };
  }

  const recentMax = recentBuckets.reduce((max, b) => Math.max(max, b.requests), 0);
  const quietFloor = Math.max(20, Math.floor(zoneReqThreshold / 10));

  if (peak > 0 && recentMax < peak * 0.15 && recentMax < quietFloor) {
    return { ongoing: false, summary: `subsided (${timeline})` };
  }

  return { ongoing: true, summary: `ongoing (${timeline})` };
}

export function assessZoneAnomaly(input: {
  metrics: ZoneWindowMetrics;
  breakdown: ZoneTrafficBreakdown | null;
  accessLookup: AccessAppsLookupResult;
  config: SentinelConfig;
  escalated: boolean;
  windowEndMs: number;
}): ZoneTriageAssessment {
  const { metrics, breakdown, accessLookup, config, escalated, windowEndMs } = input;
  const total = metrics.requests;
  const redirect301302 = metrics.status301 + metrics.status302;
  const redirectRatio = total > 0 ? redirect301302 / total : 0;
  const nonRedirectRequests = Math.max(0, total - metrics.status3xx);
  const trend = assessBurstTrend(
    breakdown?.minuteBuckets ?? [],
    windowEndMs,
    config.zoneReqThreshold,
  );

  const hostAccessMap = new Map<string, HostAccessStatus>();
  let accessProtectedReqs = 0;
  let hasUnknownAccessHost = false;

  for (const h of breakdown?.topHosts ?? []) {
    const status = resolveHostAccessStatus(h.host, accessLookup, config.accessProtectedHosts);
    hostAccessMap.set(h.host, status);
    if (status === "protected_api" || status === "protected_config") {
      accessProtectedReqs += h.requests;
    } else if (status === "unknown_no_permission" || status === "unknown_error") {
      hasUnknownAccessHost = true;
    }
  }

  const accessProtectedRatio = total > 0 ? accessProtectedReqs / total : 0;
  const dominantHostProtected = accessProtectedRatio >= 0.8;
  const redirectDominated = redirectRatio >= 0.8;

  const low5xx =
    metrics.status5xx < Math.min(10, config.zone5xxThreshold) &&
    (total === 0 || metrics.status5xx / total < 0.01);
  const noWaf = metrics.wafEvents === 0;

  const origin5xxImpact =
    metrics.status5xx >= config.zone5xxThreshold ||
    (metrics.status5xx >= 10 && total > 0 && metrics.status5xx / total >= 0.05);
  const nonRedirectSurge = nonRedirectRequests >= config.zoneReqThreshold;
  const wafSurge = metrics.wafEvents >= config.zoneWafThreshold;
  const originImpacted = origin5xxImpact || nonRedirectSurge;

  // Path classification for scanner/probe triage (fail-safe when path data is missing or sparse)
  const pathStats =
    breakdown && !breakdown.partial && breakdown.uniquePathCount !== null
      ? (breakdown.pathSummary ?? classifyPathTraffic(breakdown.topPaths))
      : { analyzedRequests: 0, scannerRequests: 0, normalRequests: 0 };
  const pathCoverage = total > 0 ? pathStats.analyzedRequests / total : 0;
  const scannerPathRatio =
    pathStats.analyzedRequests > 0 ? pathStats.scannerRequests / pathStats.analyzedRequests : 0;
  const unaccountedRequests = Math.max(0, total - pathStats.analyzedRequests);
  const nonScannerUpperBound = pathStats.normalRequests + unaccountedRequests;

  const pathDataSufficient =
    breakdown !== null &&
    !breakdown.partial &&
    breakdown.uniquePathCount !== null &&
    pathStats.analyzedRequests > 0 &&
    pathCoverage >= 0.6;

  // Require both >=80% scanner share AND proof that normal + unaccounted paths cannot explain the 5xx
  const scannerProbeDominated =
    pathDataSufficient &&
    scannerPathRatio >= 0.8 &&
    (metrics.status5xx === 0 ||
      (nonScannerUpperBound < config.zone5xxThreshold &&
        nonScannerUpperBound < metrics.status5xx * 0.5));

  const clearlyAttackMagnitude =
    nonRedirectSurge || metrics.status5xx >= config.zone5xxThreshold * 4 || escalated;

  const isSubsidedScannerNo2xx =
    trend.ongoing === false &&
    metrics.status2xx === 0 &&
    scannerProbeDominated &&
    !clearlyAttackMagnitude;

  const sensitivePath2xxRisk = scannerProbeDominated && metrics.status2xx > 0;

  // Tier 1: Access-protected redirect scan with low/zero 5xx and no WAF -> Observe only
  if (dominantHostProtected && redirectDominated && low5xx && noWaf && !originImpacted) {
    const burstNote = trend.ongoing === false ? "burst already subsided; " : "";
    return {
      level: "observe",
      headline: "Observe — Access-protected redirect burst",
      guidance: `Observe only — do NOT enable Under Attack Mode. Traffic is concentrated on Access-protected host(s) returning 301/302 redirects (${Math.round(redirectRatio * 100)}%) with low/zero 5xx and no WAF events (${burstNote}origin likely unaffected). Use /status if manual override is needed.`,
      showUnderAttackButton: false,
      showBlockIpButtons: true,
      scannerProbeDominated,
      redirectRatio,
      nonRedirectRequests,
      accessProtectedRatio,
      trend,
      originImpacted,
      hostAccessMap,
    };
  }

  // Tier 3: Sustained burst + origin impact (5xx surge or non-redirect traffic surge),
  // sensitive/scanner paths returning 2xx, or active WAF flood -> Escalate.
  // Exception: a subsided, moderate-volume scanner probe with 0x 2xx downgrades to Review.
  const shouldEscalate =
    sensitivePath2xxRisk ||
    (origin5xxImpact &&
      !isSubsidedScannerNo2xx &&
      (trend.ongoing !== false || escalated || metrics.status5xx >= config.zone5xxThreshold)) ||
    (nonRedirectSurge && (trend.ongoing !== false || escalated)) ||
    (wafSurge && (originImpacted || trend.ongoing !== false)) ||
    (escalated && !dominantHostProtected && !redirectDominated);

  if (shouldEscalate) {
    const impactParts: string[] = [];
    if (trend.ongoing === true) impactParts.push("ongoing burst");
    if (escalated) impactParts.push("2x volume escalation");
    if (sensitivePath2xxRisk) {
      impactParts.push(`2xx responses on scanner/sensitive paths (${metrics.status2xx})`);
    }
    if (origin5xxImpact) impactParts.push(`5xx surge (${metrics.status5xx})`);
    if (nonRedirectSurge) {
      impactParts.push(
        `non-redirect traffic (${nonRedirectRequests.toLocaleString("en-US")} req/5m)`,
      );
    }
    if (wafSurge) impactParts.push(`WAF events (${metrics.wafEvents})`);

    return {
      level: "under_attack",
      headline: "Escalate — sustained origin impact / active attack",
      guidance: `Consider enabling Under Attack Mode or blocking top attacking IPs. Active signals: ${impactParts.join("; ")}.`,
      showUnderAttackButton: true,
      showBlockIpButtons: true,
      scannerProbeDominated,
      redirectRatio,
      nonRedirectRequests,
      accessProtectedRatio,
      trend,
      originImpacted,
      hostAccessMap,
    };
  }

  // Tier 2a: Subsided scanner/probe burst with 0x 2xx -> Review (observe only, no UA/IP-block push)
  if (isSubsidedScannerNo2xx) {
    return {
      level: "investigate",
      headline: "Review — subsided scanner probe (no 2xx responses)",
      guidance: `Observe only — scanner/probe burst has already subsided with 0 successful (2xx) responses (${Math.round(scannerPathRatio * 100)}% scanner paths). No need to enable Under Attack Mode or block IPs unless probes resume. Use /status if manual override is needed.`,
      showUnderAttackButton: false,
      showBlockIpButtons: false,
      scannerProbeDominated,
      redirectRatio,
      nonRedirectRequests,
      accessProtectedRatio,
      trend,
      originImpacted,
      hostAccessMap,
    };
  }

  // Tier 2b: Ambiguous / subsided / Access unverified -> Review before zone-wide mitigation
  const reviewReasons: string[] = [];
  if (redirectDominated && hasUnknownAccessHost) {
    reviewReasons.push(
      "mostly 301/302 redirects, but Access protection could not be verified (grant Account Access:Read permission or configure ACCESS_PROTECTED_HOSTS)",
    );
  } else if (redirectDominated) {
    reviewReasons.push("mostly 301/302 redirects on host(s) without verified Access protection");
  }
  if (trend.ongoing === false) {
    reviewReasons.push("burst appears to have subsided");
  }
  if (!originImpacted && low5xx) {
    reviewReasons.push("low/zero 5xx");
  }

  return {
    level: "investigate",
    headline: "Review — verify before zone-wide Under Attack",
    guidance: `Review host and logs before enabling zone-wide Under Attack (${reviewReasons.join("; ") || "no sustained origin impact confirmed"}). Use /status if manual override is needed.`,
    showUnderAttackButton: false,
    showBlockIpButtons: true,
    scannerProbeDominated,
    redirectRatio,
    nonRedirectRequests,
    accessProtectedRatio,
    trend,
    originImpacted,
    hostAccessMap,
  };
}

function formatHostStatusSummary(h: HostBreakdown): string {
  const parts: string[] = [];
  const redir = h.status301 + h.status302;
  if (redir > 0) parts.push(`301/302: ${redir.toLocaleString("en-US")}`);
  if (h.status2xx > 0) parts.push(`2xx: ${h.status2xx.toLocaleString("en-US")}`);
  if (h.status4xx > 0) parts.push(`4xx: ${h.status4xx.toLocaleString("en-US")}`);
  if (h.status5xx > 0) parts.push(`5xx: ${h.status5xx.toLocaleString("en-US")}`);
  return parts.length > 0 ? parts.join(", ") : "other";
}

export function formatBreakdownSections(
  metrics: ZoneWindowMetrics,
  breakdown: ZoneTrafficBreakdown | null,
  hostAccessMap: Map<string, HostAccessStatus>,
  accessLookup: AccessAppsLookupResult,
  configPatterns: Set<string>,
): string[] {
  const total = Math.max(1, metrics.requests);
  const lines: string[] = [];

  if (!breakdown) {
    lines.push("<b>Traffic Breakdown:</b> <i>Unavailable (GraphQL breakdown failed)</i>");
    return lines;
  }

  // Top Hosts
  lines.push("<b>Top Hosts:</b>");
  if (breakdown.topHosts.length === 0) {
    lines.push("<i>No host data in window</i>");
  } else {
    breakdown.topHosts.forEach((h, idx) => {
      const pct = Math.round((h.requests / total) * 100);
      const accessStatus =
        hostAccessMap.get(h.host) ?? resolveHostAccessStatus(h.host, accessLookup, configPatterns);
      lines.push(
        `${idx + 1}. <code>${escapeHtml(h.host)}</code> — <b>${h.requests.toLocaleString("en-US")}</b> (${pct}%) [${formatHostStatusSummary(h)}] · ${formatAccessBadge(accessStatus)}`,
      );
    });
  }

  // Top Countries
  if (breakdown.topCountries.length > 0) {
    const countrySummary = breakdown.topCountries
      .map(
        (c) =>
          `${escapeHtml(c.country)}: <b>${c.requests.toLocaleString("en-US")}</b> (${Math.round((c.requests / total) * 100)}%)`,
      )
      .join(", ");
    lines.push("", `<b>Top Countries:</b> ${countrySummary}`);
  }

  // Top Paths / Unique Path Count
  if (breakdown.uniquePathCount !== null) {
    const uniqueLabel = breakdown.uniquePathsTruncated
      ? `${breakdown.uniquePathCount}+ unique`
      : `${breakdown.uniquePathCount} unique`;
    const topPathShare =
      breakdown.topPaths[0] && metrics.requests > 0
        ? breakdown.topPaths[0].requests / metrics.requests
        : 0;
    const isDispersed =
      (breakdown.uniquePathsTruncated || breakdown.uniquePathCount >= 20) && topPathShare < 0.15;
    const pathStats = breakdown.pathSummary ?? classifyPathTraffic(breakdown.topPaths);
    const scannerShare =
      pathStats.analyzedRequests > 0 ? pathStats.scannerRequests / pathStats.analyzedRequests : 0;
    const isScannerHeavy = pathStats.analyzedRequests > 0 && scannerShare >= 0.8;
    const pathTag = isDispersed
      ? isScannerHeavy
        ? " · dispersed scanner probes"
        : " · dispersed scan"
      : isScannerHeavy
        ? " · scanner probes"
        : "";
    const pathHeader = `<b>Paths (${uniqueLabel}${pathTag}):</b>`;

    if (breakdown.topPaths.length > 0) {
      const topPathItems = breakdown.topPaths
        .map((p) => `<code>${escapeHtml(p.path)}</code> (${p.requests.toLocaleString("en-US")})`)
        .join(", ");
      lines.push("", pathHeader, topPathItems);
    } else {
      lines.push("", pathHeader, "<i>No path data</i>");
    }
  } else if (breakdown.partial) {
    lines.push("", "<b>Paths:</b> <i>Unavailable on current GraphQL query</i>");
  }

  // Honest Access API limitation note when API failed or lacked permissions
  if (accessLookup.status === "unauthorized") {
    const fallbackNote =
      configPatterns.size > 0
        ? `using ACCESS_PROTECTED_HOSTS config (${configPatterns.size} pattern${configPatterns.size === 1 ? "" : "s"})`
        : "no ACCESS_PROTECTED_HOSTS configured";
    lines.push(
      "",
      `<i>ℹ️ Access auto-detection unavailable (token lacks Account Access:Read); ${fallbackNote}.</i>`,
    );
  } else if (accessLookup.status === "error") {
    lines.push(
      "",
      `<i>ℹ️ Access auto-detection error (${escapeHtml(accessLookup.error ?? "unknown")}); falling back to config only.</i>`,
    );
  }

  return lines;
}

export function formatTopIpsLines(topIps: TopAttackerIp[]): string {
  if (topIps.length === 0) return "<i>No firewall events in window</i>";
  return topIps
    .map(
      (item, idx) =>
        `${idx + 1}. <code>${escapeHtml(item.ip)}</code> (${escapeHtml(item.country)}) — <b>${item.count}</b> hits [${escapeHtml(item.sampleAction)}] <code>${escapeHtml(item.samplePath)}</code>`,
    )
    .join("\n");
}

export async function buildZoneActionKeyboard(
  kv: KVNamespace | undefined,
  zone: Pick<ZoneInfo, "id" | "name">,
  securityLevel: string,
  topIps: TopAttackerIp[],
  options: { includeUnderAttackOn?: boolean; includeBlockIps?: boolean } = {},
): Promise<InlineKeyboardButton[][]> {
  const rows: InlineKeyboardButton[][] = [];
  if (!kv) return rows;

  const isUnderAttack = securityLevel === "under_attack";
  const includeUnderAttackOn = options.includeUnderAttackOn ?? true;
  const includeBlockIps = options.includeBlockIps ?? true;
  const showToggle = isUnderAttack || includeUnderAttackOn;

  const togglePromise = showToggle
    ? storePendingAction(
        kv,
        isUnderAttack
          ? { type: "under_attack_off", zoneId: zone.id, zoneName: zone.name }
          : { type: "under_attack_on", zoneId: zone.id, zoneName: zone.name },
      )
    : Promise.resolve(null);

  const [toggleId, refreshId] = await Promise.all([
    togglePromise,
    storePendingAction(kv, { type: "refresh_top", zoneId: zone.id, zoneName: zone.name }),
  ]);

  const primaryRow: InlineKeyboardButton[] = [];
  if (toggleId) {
    primaryRow.push({
      text: isUnderAttack ? "✅ Restore Normal Mode" : "🛡️ Enable Under Attack",
      callback_data: `p:${toggleId}`,
    });
  }
  if (refreshId) {
    primaryRow.push({ text: "🔍 Refresh Top IPs", callback_data: `r:${refreshId}` });
  }
  if (primaryRow.length > 0) rows.push(primaryRow);

  if (includeBlockIps) {
    for (const attacker of topIps.slice(0, 3)) {
      const blockId = await storePendingAction(kv, {
        type: "block_ip",
        zoneId: zone.id,
        zoneName: zone.name,
        ip: attacker.ip,
      });
      if (blockId) {
        rows.push([
          {
            text: `🚫 Block ${attacker.ip} (${attacker.count})`,
            callback_data: `p:${blockId}`,
          },
        ]);
      }
    }
  }

  return rows;
}

export async function runPatrol(
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  options: { notifyIfClear?: boolean; chatId?: string | number; now?: Date } = {},
): Promise<PatrolSummary> {
  const cfg = parseConfig(env);
  const chatId = options.chatId ?? env.TELEGRAM_CHAT_ID;
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  const windowStart = new Date(nowMs - 5 * 60 * 1000).toISOString();
  const windowEnd = now.toISOString();
  const utcDayStart = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0),
  ).toISOString();

  const summary: PatrolSummary = {
    zonesScanned: 0,
    workersScanned: 0,
    dailyWorkerRequests: 0,
    alertsTriggered: 0,
    alertsSuppressed: 0,
    errors: [],
  };

  // 1. Patrol all active domains (zones)
  let zones: ZoneInfo[] = [];
  try {
    zones = await cf.listActiveZones();
    summary.zonesScanned = zones.length;
  } catch (err) {
    summary.errors.push(`Zones list failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  let accessLookupPromise: Promise<AccessAppsLookupResult> | null = null;
  const getAccessLookup = (): Promise<AccessAppsLookupResult> => {
    if (!accessLookupPromise) {
      accessLookupPromise = cf.listAccessAppHostnames();
    }
    return accessLookupPromise;
  };

  for (const zone of zones) {
    try {
      const metrics = await cf.queryZoneMetrics(zone.id, windowStart, windowEnd);
      const reasons: string[] = [];
      let peakMetric = 0;

      if (metrics.requests >= cfg.zoneReqThreshold) {
        reasons.push(
          `Traffic spike: <b>${metrics.requests.toLocaleString("en-US")}</b> req/5m (≥ ${cfg.zoneReqThreshold.toLocaleString("en-US")})`,
        );
        peakMetric = Math.max(peakMetric, metrics.requests);
      }
      if (metrics.status5xx >= cfg.zone5xxThreshold) {
        reasons.push(`5xx surge: <b>${metrics.status5xx}</b>/5m (≥ ${cfg.zone5xxThreshold})`);
        peakMetric = Math.max(peakMetric, metrics.status5xx);
      }
      if (metrics.wafEvents >= cfg.zoneWafThreshold) {
        reasons.push(`WAF events: <b>${metrics.wafEvents}</b>/5m (≥ ${cfg.zoneWafThreshold})`);
        peakMetric = Math.max(peakMetric, metrics.wafEvents);
      }

      if (reasons.length === 0) continue;

      const cd = await checkCooldown(
        env.SENTINEL_KV,
        `zone:${zone.id}`,
        peakMetric,
        cfg.alertCooldownSeconds,
        nowMs,
      );
      if (!cd.send) {
        summary.alertsSuppressed += 1;
        continue;
      }

      const [secLevel, breakdown, accessLookup] = await Promise.all([
        cf.getZoneSecurityLevel(zone.id).catch(() => "unknown"),
        cf.queryZoneBreakdown(zone.id, windowStart, windowEnd).catch(() => null),
        getAccessLookup(),
      ]);

      const assessment = assessZoneAnomaly({
        metrics,
        breakdown,
        accessLookup,
        config: cfg,
        escalated: cd.escalated,
        windowEndMs: nowMs,
      });

      const keyboard = await buildZoneActionKeyboard(
        env.SENTINEL_KV,
        zone,
        secLevel,
        metrics.topIps,
        {
          includeUnderAttackOn: assessment.showUnderAttackButton,
          includeBlockIps: assessment.showBlockIpButtons,
        },
      );

      const levelTag =
        assessment.level === "observe" ? "ℹ️" : assessment.level === "under_attack" ? "🚨" : "⚠️";
      const levelLabel =
        assessment.level === "observe"
          ? "Observe"
          : assessment.level === "under_attack"
            ? "Escalate"
            : "Review";
      const escalationPrefix = cd.escalated ? "[ESCALATION] " : "";
      const header = `${levelTag} <b>${escalationPrefix}Domain Anomaly [${levelLabel}]: ${escapeHtml(zone.name)}</b>`;

      const primaryHost = breakdown?.topHosts[0];
      const primaryHostLine = primaryHost
        ? `Primary host: <code>${escapeHtml(primaryHost.host)}</code> (${Math.round((primaryHost.requests / Math.max(1, metrics.requests)) * 100)}%)`
        : null;

      const other3xx = Math.max(0, metrics.status3xx - metrics.status301 - metrics.status302);
      const statusParts = [
        `301: <b>${metrics.status301.toLocaleString("en-US")}</b>`,
        `302: <b>${metrics.status302.toLocaleString("en-US")}</b>`,
        ...(other3xx > 0 ? [`other 3xx: <b>${other3xx.toLocaleString("en-US")}</b>`] : []),
        `4xx: <b>${metrics.status4xx.toLocaleString("en-US")}</b>`,
        `5xx: <b>${metrics.status5xx.toLocaleString("en-US")}</b>`,
        `2xx: <b>${metrics.status2xx.toLocaleString("en-US")}</b>`,
      ];

      const recIcon =
        assessment.level === "observe" ? "👀" : assessment.level === "under_attack" ? "🛡️" : "🔎";

      const breakdownLines = formatBreakdownSections(
        metrics,
        breakdown,
        assessment.hostAccessMap,
        accessLookup,
        cfg.accessProtectedHosts,
      );

      const text = [
        header,
        ...(primaryHostLine ? [primaryHostLine] : []),
        "",
        ...reasons.map((r) => `• ${r}`),
        `• Status: ${statusParts.join(" | ")}`,
        `• Redirects: <b>${Math.round(assessment.redirectRatio * 100)}%</b> | Non-redirect: <b>${assessment.nonRedirectRequests.toLocaleString("en-US")}</b> | WAF: <b>${metrics.wafEvents}</b> | Security: <code>${escapeHtml(secLevel)}</code>`,
        `• Trend: <b>${escapeHtml(assessment.trend.summary)}</b>`,
        "",
        ...breakdownLines,
        "",
        "<b>Top Attacking IPs (5m WAF):</b>",
        formatTopIpsLines(metrics.topIps.slice(0, 3)),
        "",
        "<b>Recommendation:</b>",
        `${recIcon} <b>${escapeHtml(assessment.headline)}</b>`,
        escapeHtml(assessment.guidance),
        ...(env.SENTINEL_KV
          ? []
          : ["", "<i>⚠️ SENTINEL_KV unbound — one-click action buttons disabled.</i>"]),
      ].join("\n");

      await tg.sendMessage(chatId, text, keyboard);
      summary.alertsTriggered += 1;
    } catch (err) {
      summary.errors.push(`Zone ${zone.name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // 2. Patrol all Workers across the account (5m spike/errors + UTC daily quota guard)
  try {
    const [windowWorkers, dailyWorkers] = await Promise.all([
      cf.queryWorkerMetrics(windowStart, windowEnd),
      cf.queryWorkerMetrics(utcDayStart, windowEnd),
    ]);

    const monitoredWindow = windowWorkers.filter((w) => !cfg.ignoreWorkerNames.has(w.scriptName));
    summary.workersScanned = monitoredWindow.length;
    summary.dailyWorkerRequests = dailyWorkers.reduce((acc, w) => acc + w.requests, 0);

    for (const worker of monitoredWindow) {
      const reasons: string[] = [];
      let peakMetric = 0;

      if (worker.requests >= cfg.workerReqThreshold) {
        reasons.push(`Request spike: <b>${worker.requests}</b>/5m (≥ ${cfg.workerReqThreshold})`);
        peakMetric = Math.max(peakMetric, worker.requests);
      }
      if (worker.errors >= cfg.workerErrorThreshold) {
        reasons.push(`Errors surge: <b>${worker.errors}</b>/5m (≥ ${cfg.workerErrorThreshold})`);
        peakMetric = Math.max(peakMetric, worker.errors);
      }

      if (reasons.length === 0) continue;

      const cd = await checkCooldown(
        env.SENTINEL_KV,
        `worker:${worker.scriptName}`,
        peakMetric,
        cfg.alertCooldownSeconds,
        nowMs,
      );
      if (!cd.send) {
        summary.alertsSuppressed += 1;
        continue;
      }

      const header = cd.escalated
        ? `🚨 <b>[ESCALATION] Worker Anomaly: ${escapeHtml(worker.scriptName)}</b>`
        : `⚠️ <b>Worker Anomaly Detected: ${escapeHtml(worker.scriptName)}</b>`;

      const text = [
        header,
        "",
        ...reasons.map((r) => `• ${r}`),
        `• Subrequests (5m): <b>${worker.subrequests}</b>`,
        `• Account UTC Daily Total: <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b>`,
        "",
        "<i>Tip: Check associated domain or enable Under Attack Mode to protect Worker quota and Observability GB allowance.</i>",
      ].join("\n");

      await tg.sendMessage(chatId, text);
      summary.alertsTriggered += 1;
    }

    if (summary.dailyWorkerRequests >= cfg.workerDailyQuotaWarn) {
      const cd = await checkCooldown(
        env.SENTINEL_KV,
        "account:worker_daily_quota",
        summary.dailyWorkerRequests,
        cfg.alertCooldownSeconds * 4,
        nowMs,
      );
      if (cd.send) {
        const topScripts = dailyWorkers
          .slice(0, 5)
          .map(
            (w) =>
              `• <code>${escapeHtml(w.scriptName)}</code>: <b>${w.requests.toLocaleString("en-US")}</b> req (${w.errors} err)`,
          )
          .join("\n");

        const text = [
          "💸 <b>Worker Daily Quota / Cost Guard Alert</b>",
          "",
          `Account UTC daily requests reached <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b> (warn ≥ ${cfg.workerDailyQuotaWarn.toLocaleString("en-US")}).`,
          "",
          "<b>Top Workers Today:</b>",
          topScripts || "<i>None</i>",
        ].join("\n");

        await tg.sendMessage(chatId, text);
        summary.alertsTriggered += 1;
      } else {
        summary.alertsSuppressed += 1;
      }
    }
  } catch (err) {
    summary.errors.push(
      `Workers patrol failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (options.notifyIfClear && summary.alertsTriggered === 0) {
    const errLine =
      summary.errors.length > 0
        ? `\n\n⚠️ Partial errors:\n${summary.errors.map((e) => `• ${escapeHtml(e)}`).join("\n")}`
        : "";
    await tg.sendMessage(
      chatId,
      `✅ <b>Patrol Clear</b>\nScanned <b>${summary.zonesScanned}</b> domains & <b>${summary.workersScanned}</b> active workers (5m).\nAccount UTC daily Worker requests: <b>${summary.dailyWorkerRequests.toLocaleString("en-US")}</b>.${errLine}`,
    );
  }

  return summary;
}

export async function sendStatusReport(
  env: Env,
  cf: CloudflareClient,
  tg: TelegramClient,
  chatId: string | number,
  now = new Date(),
): Promise<void> {
  const nowMs = now.getTime();
  const oneHourAgo = new Date(nowMs - 60 * 60 * 1000).toISOString();
  const nowIso = now.toISOString();
  const utcDayStart = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 0, 0, 0),
  ).toISOString();

  const heartbeat = await heartbeatStatus(env, nowMs);
  const [zones, scriptNames, hourWorkers, dailyWorkers] = await Promise.all([
    cf.listActiveZones(),
    cf.listWorkerScripts().catch(() => [] as string[]),
    cf.queryWorkerMetrics(oneHourAgo, nowIso),
    cf.queryWorkerMetrics(utcDayStart, nowIso),
  ]).catch(async (error) => {
    await tg.sendMessage(chatId, heartbeat);
    throw error;
  });

  const zoneLines: string[] = [];
  const keyboard: InlineKeyboardButton[][] = [];

  for (const zone of zones) {
    const [metrics, secLevel] = await Promise.all([
      cf.queryZoneMetrics(zone.id, oneHourAgo, nowIso, 100).catch(() => null),
      cf.getZoneSecurityLevel(zone.id).catch(() => "unknown"),
    ]);

    const badge = secLevel === "under_attack" ? "🛡️" : "🟢";
    if (metrics) {
      zoneLines.push(
        `${badge} <b>${escapeHtml(zone.name)}</b> [<code>${escapeHtml(secLevel)}</code>]\n   1h: <b>${metrics.requests}</b> req | 5xx: <b>${metrics.status5xx}</b> | WAF: <b>${metrics.wafEvents}</b>`,
      );
    } else {
      zoneLines.push(
        `${badge} <b>${escapeHtml(zone.name)}</b> [<code>${escapeHtml(secLevel)}</code>] (metrics unavailable)`,
      );
    }

    if (env.SENTINEL_KV) {
      const isUa = secLevel === "under_attack";
      const [toggleId, topId] = await Promise.all([
        storePendingAction(env.SENTINEL_KV, {
          type: isUa ? "under_attack_off" : "under_attack_on",
          zoneId: zone.id,
          zoneName: zone.name,
        }),
        storePendingAction(env.SENTINEL_KV, {
          type: "refresh_top",
          zoneId: zone.id,
          zoneName: zone.name,
        }),
      ]);
      const row: InlineKeyboardButton[] = [];
      if (toggleId) {
        row.push({
          text: isUa ? `✅ Restore ${zone.name}` : `🛡️ UA ${zone.name}`,
          callback_data: `p:${toggleId}`,
        });
      }
      if (topId) {
        row.push({ text: "🔍 Top IPs", callback_data: `r:${topId}` });
      }
      if (row.length > 0) keyboard.push(row);
    }
  }

  const workerMap = new Map(hourWorkers.map((w) => [w.scriptName, w]));
  const allNames = [...new Set([...scriptNames, ...hourWorkers.map((w) => w.scriptName)])].sort();
  const workerLines = allNames.slice(0, 15).map((name) => {
    const m = workerMap.get(name);
    const reqs = m?.requests ?? 0;
    const errs = m?.errors ?? 0;
    const icon = errs > 0 ? "🟡" : "⚡";
    return `${icon} <code>${escapeHtml(name)}</code> — 1h: <b>${reqs}</b> req | <b>${errs}</b> err`;
  });

  const dailyTotal = dailyWorkers.reduce((acc, w) => acc + w.requests, 0);
  const cfg = parseConfig(env);

  const lines = [
    "📡 <b>CF-Sentinel Account Status</b>",
    heartbeat,
    "",
    `<b>Domains (${zones.length}):</b>`,
    ...(zoneLines.length > 0 ? zoneLines : ["<i>No active zones found</i>"]),
    "",
    `<b>Workers (${allNames.length}) — UTC Today: ${dailyTotal.toLocaleString("en-US")} / warn ${cfg.workerDailyQuotaWarn.toLocaleString("en-US")}:</b>`,
    ...(workerLines.length > 0 ? workerLines : ["<i>No workers found</i>"]),
    ...(env.SENTINEL_KV
      ? []
      : ["", "<i>⚠️ SENTINEL_KV not bound: buttons & cooldowns inactive.</i>"]),
  ];

  await tg.sendMessage(chatId, lines.join("\n"), keyboard);
}
