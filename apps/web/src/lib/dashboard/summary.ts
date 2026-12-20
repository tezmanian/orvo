import { z } from 'zod';

/*
 * Dashboard summary contract. Summaries are foreign input (they will come from
 * plugins, see #42): everything is validated, every string is length-limited,
 * and components render the values as text only. Until the SDK carries this
 * contract it lives here; see "Follow-ups" in ARCHITECTURE.md.
 */

export const MAX_METRICS = 3;

/**
 * Only app-internal relative paths: a single leading "/", no scheme, no
 * protocol-relative "//", no backslashes, no control characters.
 */
export function isRelativeLink(value: string): boolean {
  if (!value.startsWith('/') || value.startsWith('//')) return false;
  if (value.includes('\\')) return false;
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  return !/[\u0000-\u001f\u007f]/.test(value);
}

const text = (max: number) => z.string().trim().min(1).max(max);

export const SUMMARY_STATUSES = ['connected', 'warning', 'not-configured'] as const;

export const metricSchema = z.object({ label: text(40), value: text(40) });

export const linkSchema = z.object({
  label: text(60),
  href: z.string().max(200).refine(isRelativeLink, 'must be a relative path'),
});

export const pluginSummarySchema = z.object({
  id: text(100),
  name: text(80),
  /** Short text shown in the icon tile, e.g. "DK". */
  abbr: text(3),
  status: z.enum(SUMMARY_STATUSES),
  metrics: z.array(metricSchema).max(MAX_METRICS),
  link: linkSchema,
});
export type PluginSummary = z.infer<typeof pluginSummarySchema>;

export const attentionItemSchema = z.object({
  pluginId: text(100),
  pluginName: text(80),
  message: text(200),
  link: linkSchema.optional(),
});
export type AttentionItem = z.infer<typeof attentionItemSchema>;

export const recentActionSchema = z.object({
  at: z.iso.datetime({ offset: true }),
  plugin: text(80),
  action: text(100),
  result: z.enum(['success', 'failure']),
});
export type RecentAction = z.infer<typeof recentActionSchema>;

export function parsePluginSummary(input: unknown): PluginSummary | null {
  const parsed = pluginSummarySchema.safeParse(input);
  return parsed.success ? parsed.data : null;
}

function parseList<T>(input: unknown, schema: z.ZodType<T>): T[] {
  if (!Array.isArray(input)) return [];
  return input.flatMap((item) => {
    const parsed = schema.safeParse(item);
    return parsed.success ? [parsed.data] : [];
  });
}

/** Invalid entries are dropped instead of failing the whole dashboard. */
export function parseSummaries(input: unknown): PluginSummary[] {
  return parseList(input, pluginSummarySchema);
}

export function parseAttentionItems(input: unknown): AttentionItem[] {
  return parseList(input, attentionItemSchema);
}

export function parseRecentActions(input: unknown): RecentAction[] {
  return parseList(input, recentActionSchema);
}

export type CardState = PluginSummary['status'];

/** Card variant for a plugin; a plugin without summary is not set up. */
export function cardState(summary: PluginSummary | null | undefined): CardState {
  return summary ? summary.status : 'not-configured';
}

/** Summaries that need the admin's attention (warnings only). */
export function needsAttention(summaries: readonly PluginSummary[]): PluginSummary[] {
  return summaries.filter((s) => s.status === 'warning');
}
