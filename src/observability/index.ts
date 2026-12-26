/**
 * Visra v0.8.0 (Layer 2 — Observability) (src/observability/index.ts).
 * Zero-dependency W3C Trace Context (`traceparent`) propagation and secret-redacting
 * structured JSON logging compatible with OpenTelemetry/Loki/Datadog/CloudWatch.
 */

import { randomBytes } from 'node:crypto';

export type LogLevel = 'info' | 'warn' | 'error';

export interface TraceContext {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId?: string;
  readonly traceFlags: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const ALL_ZERO_TRACE = /^0{32}$/;
const ALL_ZERO_SPAN = /^0{16}$/;

const SECRET_KEY_RE = /(authorization|token|password|secret|api[-_]?key|signing[-_]?key|cookie)/i;

const LEVEL_RANK: Readonly<Record<LogLevel, number>> = {
  info: 1,
  warn: 2,
  error: 3,
};

/**
 * Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
 * Returns `undefined` when missing, malformed, or containing all-zero trace/span IDs.
 */
export function parseTraceparent(header: string | undefined): {
  readonly traceId: string;
  readonly parentSpanId: string;
  readonly traceFlags: string;
} | undefined {
  if (!header) return undefined;
  const trimmed = header.trim();
  const match = trimmed.match(TRACEPARENT_RE);
  if (!match) return undefined;
  const traceId = match[1]!.toLowerCase();
  const parentSpanId = match[2]!.toLowerCase();
  const traceFlags = match[3]!.toLowerCase();
  if (ALL_ZERO_TRACE.test(traceId) || ALL_ZERO_SPAN.test(parentSpanId)) {
    return undefined;
  }
  return { traceId, parentSpanId, traceFlags };
}

/**
 * Creates a fresh child span inheriting a valid incoming W3C traceId,
 * or starts a new random traceId when absent/invalid.
 */
export function createTraceContext(incomingHeader: string | undefined): TraceContext {
  const parsed = parseTraceparent(incomingHeader);
  const spanId = randomBytes(8).toString('hex');
  if (parsed) {
    return {
      traceId: parsed.traceId,
      spanId,
      parentSpanId: parsed.parentSpanId,
      traceFlags: parsed.traceFlags,
    };
  }
  return {
    traceId: randomBytes(16).toString('hex'),
    spanId,
    traceFlags: '01',
  };
}

export function formatTraceparent(ctx: TraceContext): string {
  return `00-${ctx.traceId}-${ctx.spanId}-${ctx.traceFlags}`;
}

function redactFields(fields: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(fields)) {
    if (SECRET_KEY_RE.test(key)) {
      out[key] = '[REDACTED]';
    } else if (val && typeof val === 'object' && !Array.isArray(val)) {
      out[key] = redactFields(val as Record<string, unknown>);
    } else {
      out[key] = val;
    }
  }
  return out;
}

export interface StructuredLogger {
  log(level: LogLevel, event: string, fields?: Readonly<Record<string, unknown>>, trace?: TraceContext): void;
  info(event: string, fields?: Readonly<Record<string, unknown>>, trace?: TraceContext): void;
  warn(event: string, fields?: Readonly<Record<string, unknown>>, trace?: TraceContext): void;
  error(event: string, fields?: Readonly<Record<string, unknown>>, trace?: TraceContext): void;
}

export function createStructuredLogger(args: {
  readonly service?: string;
  readonly nodeId?: string;
  readonly minLevel?: LogLevel;
  readonly sink?: (line: string) => void;
}): StructuredLogger {
  const service = args.service ?? 'visra';
  const nodeId = args.nodeId ?? 'local';
  const minRank = LEVEL_RANK[args.minLevel ?? 'info'];
  const sink = args.sink ?? ((line: string) => process.stdout.write(line + '\n'));

  const log = (
    level: LogLevel,
    event: string,
    fields?: Readonly<Record<string, unknown>>,
    trace?: TraceContext,
  ): void => {
    if (LEVEL_RANK[level] < minRank) return;
    const record: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level,
      service,
      nodeId,
      event,
      ...(trace
        ? {
            traceId: trace.traceId,
            spanId: trace.spanId,
            ...(trace.parentSpanId ? { parentSpanId: trace.parentSpanId } : {}),
          }
        : {}),
      ...(fields ? redactFields(fields) : {}),
    };
    sink(JSON.stringify(record));
  };

  return {
    log,
    info: (event, fields, trace) => log('info', event, fields, trace),
    warn: (event, fields, trace) => log('warn', event, fields, trace),
    error: (event, fields, trace) => log('error', event, fields, trace),
  };
}
