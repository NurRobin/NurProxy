/** One part of a duration: "3 h" is { unit: 'hour', value: 3 }. */
export interface SpanPart {
  unit: 'day' | 'hour' | 'minute' | 'second';
  value: number;
}

const UNITS: [SpanPart['unit'], number][] = [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];

/**
 * The two largest non-zero units of a duration in seconds, rounded down:
 * 9000 is 2 h 30 min, 90061 is 1 d 1 h, 42 is 42 s. Zero or less is 0 s.
 */
export function spanParts(seconds: number): SpanPart[] {
  let rest = Math.max(0, Math.floor(seconds));
  const parts: SpanPart[] = [];
  for (const [unit, size] of UNITS) {
    const value = Math.floor(rest / size);
    rest -= value * size;
    if (value > 0 || (parts.length > 0 && parts.length < 2)) parts.push({ unit, value });
    if (parts.length === 2) break;
  }
  const trimmed = parts.filter((p, i) => i === 0 || p.value > 0);
  return trimmed.length > 0 ? trimmed : [{ unit: 'second', value: 0 }];
}

/** spanParts written out in the given language ("2 hr, 30 min" / "2 Std., 30 Min."). */
export function formatSpan(seconds: number, lang: string): string {
  return spanParts(seconds)
    .map((p) => new Intl.NumberFormat(lang, { style: 'unit', unit: p.unit, unitDisplay: 'short' }).format(p.value))
    .join(' ');
}

/** At or above this the agent also warned in its log (E2): a day without the orchestrator. */
export const OFFLINE_WARN_SECONDS = 24 * 3600;
