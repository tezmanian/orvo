import { z } from 'zod';
import { fieldName, identifier, label } from './identifier.js';

/** Icons the web app ships; plugins cannot supply images or markup. */
export const ICONS = [
  'box',
  'container',
  'server',
  'network',
  'shield',
  'globe',
  'database',
  'cpu',
  'hard-drive',
  'settings',
] as const;

const column = z.object({ field: fieldName, label }).strict();

export const tableViewSchema = z
  .object({
    type: z.literal('table'),
    id: identifier,
    title: label,
    /** Resource kind listed in the table. */
    resource: identifier,
    columns: z.array(column).min(1).max(20),
    /** Action ids offered per row. */
    rowActions: z.array(identifier).default([]),
  })
  .strict();

export const detailViewSchema = z
  .object({
    type: z.literal('detail'),
    id: identifier,
    title: label,
    resource: identifier,
    sections: z
      .array(z.object({ title: label, fields: z.array(column).min(1).max(30) }).strict())
      .min(1)
      .max(20),
  })
  .strict();

export const formViewSchema = z
  .object({
    type: z.literal('form'),
    id: identifier,
    title: label,
    /** Action whose `input` schema is rendered as the form. */
    action: identifier,
  })
  .strict();

/** Log view; reachable from detail/row actions only, never from navigation. */
export const logsViewSchema = z
  .object({
    type: z.literal('logs'),
    id: identifier,
    title: label,
    /** Resource kind whose logs are shown. */
    resource: identifier,
    /** Id of the plugin's stream/log action; must target `resource`. */
    action: identifier,
  })
  .strict();

export const viewSchema = z.discriminatedUnion('type', [
  tableViewSchema,
  detailViewSchema,
  formViewSchema,
  logsViewSchema,
]);

export const navigationEntrySchema = z
  .object({
    id: identifier,
    label,
    icon: z.enum(ICONS),
    /** Id of a view of this plugin. */
    view: identifier,
  })
  .strict();

export const uiSchema = z
  .object({
    navigation: z.array(navigationEntrySchema).max(20).default([]),
    views: z.array(viewSchema).max(50).default([]),
  })
  .strict();

export type PluginView = z.infer<typeof viewSchema>;
export type PluginUi = z.infer<typeof uiSchema>;
