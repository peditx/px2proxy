/**
 * Single ping definition + normalization for every surface (dashboard,
 * node list, diagnostics): warm-connection RTT, median of 3 samples,
 * measured by the backend (`health.rs`). The frontend never invents,
 * stores-as-live, or rescales a ping — it only normalizes what the
 * backend reported into one of three states:
 *
 * - measured: a real median RTT in ms
 * - untested: never probed (latency 0 / null, no loss)  -> "—"
 * - timeout:  probed and failed (loss 100, or an absurd spike that
 *             cannot be an RTT)                          -> "timeout"
 *
 * A failed probe must never keep showing the previous stale value, and
 * a timeout must never render as a huge fake ping.
 */

export type PingBand =
  | 'excellent'
  | 'good'
  | 'fair'
  | 'poor'
  | 'unstable'
  | 'timeout'
  | 'untested';

export interface NormalizedPing {
  band: PingBand;
  /** Rounded median RTT; null unless band is a measured band. */
  ms: number | null;
}

/** Above this a "ping" is a stalled request, not an RTT. */
export const PING_ABSURD_MS = 10_000;

/** Band thresholds (ms), tuned for gaming from a filtered network. */
export const PING_BAND_LIMITS: Array<{ band: PingBand; maxMs: number }> = [
  { band: 'excellent', maxMs: 60 },
  { band: 'good', maxMs: 120 },
  { band: 'fair', maxMs: 200 },
  { band: 'poor', maxMs: Number.POSITIVE_INFINITY },
];

export const PING_BAND_ORDER: PingBand[] = [
  'excellent',
  'good',
  'fair',
  'poor',
  'unstable',
  'untested',
  'timeout',
];

export function normalizePing(
  latencyMs: number | null | undefined,
  lossPercent?: number | null,
  stable?: boolean,
): NormalizedPing {
  const loss = lossPercent ?? 0;
  if (loss >= 100) return { band: 'timeout', ms: null };
  if (latencyMs === null || latencyMs === undefined || !Number.isFinite(latencyMs)) {
    return { band: 'untested', ms: null };
  }
  if (latencyMs <= 0) return { band: 'untested', ms: null };
  if (latencyMs > PING_ABSURD_MS) return { band: 'timeout', ms: null };
  const ms = Math.max(1, Math.round(latencyMs));
  // A measured-but-unstable config keeps its number for diagnosis, but
  // never a green band: one fast round while UDP dies is not usable.
  if (stable === false) return { band: 'unstable', ms };
  const band = PING_BAND_LIMITS.find((b) => ms <= b.maxMs)?.band ?? 'poor';
  return { band, ms };
}

/** Canonical display: "83 ms", "—" (untested), "timeout". */
export function formatPing(
  latencyMs: number | null | undefined,
  lossPercent?: number | null,
  timeoutLabel = 'timeout',
): string {
  const p = normalizePing(latencyMs, lossPercent);
  if (p.ms !== null) return `${p.ms} ms`;
  return p.band === 'timeout' ? timeoutLabel : '—';
}

export interface PingGroup<T> {
  band: PingBand;
  items: T[];
}

/**
 * Group configs by ping band, best first, ascending inside each band.
 * Stable: equal pings keep their original list order, so re-probing
 * never reshuffles rows that did not actually change band/value.
 */
export function groupByPing<T>(
  items: readonly T[],
  pingOf: (item: T) => {
    latencyMs: number | null | undefined;
    lossPercent?: number | null;
    pingStable?: boolean;
  },
): Array<PingGroup<T>> {
  const decorated = items.map((item, index) => {
    const raw = pingOf(item);
    return { item, index, ping: normalizePing(raw.latencyMs, raw.lossPercent, raw.pingStable) };
  });
  const groups: Array<PingGroup<T>> = [];
  for (const band of PING_BAND_ORDER) {
    const inBand = decorated
      .filter((d) => d.ping.band === band)
      .sort((a, b) => (a.ping.ms ?? 0) - (b.ping.ms ?? 0) || a.index - b.index)
      .map((d) => d.item);
    if (inBand.length > 0) groups.push({ band, items: inBand });
  }
  return groups;
}

/**
 * Apply one probe result to a node's stored ping fields, normalized:
 * success stores the rounded median; failure stores latency 0 + loss
 * 100 (the timeout state) instead of keeping a stale earlier value.
 */
export function applyProbeResult(
  result:
    | { ok: boolean; latencyMs: number; lossPercent: number; stable?: boolean }
    | undefined,
): { latencyMs: number; lossPercent: number } | null {
  if (!result) return null;
  const p = normalizePing(result.ok ? result.latencyMs : null, result.ok ? result.lossPercent : 100, result.stable);
  if (p.ms !== null) {
    return { latencyMs: p.ms, lossPercent: Math.min(99, Math.max(0, result.lossPercent || 0)) };
  }
  return { latencyMs: 0, lossPercent: 100 };
}
