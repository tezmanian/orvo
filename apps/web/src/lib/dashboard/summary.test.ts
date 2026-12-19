import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { PluginSummaryCard } from '../../components/dashboard/plugin-summary-card';
import {
  cardState,
  isRelativeLink,
  needsAttention,
  parseRecentActions,
  parseSummaries,
  parsePluginSummary,
  type PluginSummary,
} from './summary';

const valid = {
  id: 'docker',
  name: 'Docker',
  abbr: 'DK',
  status: 'connected',
  metrics: [
    { label: 'Running', value: '12' },
    { label: 'Stopped', value: '3' },
  ],
  link: { label: 'Open Docker', href: '/docker' },
};

describe('summary contract', () => {
  it('accepts a valid summary', () => {
    expect(parsePluginSummary(valid)).toEqual(valid);
  });

  it('rejects missing fields and unknown status', () => {
    expect(parsePluginSummary({ ...valid, name: undefined })).toBeNull();
    expect(parsePluginSummary({ ...valid, link: undefined })).toBeNull();
    expect(parsePluginSummary({ ...valid, status: 'broken' })).toBeNull();
  });

  it('rejects more than three metrics', () => {
    const metrics = Array.from({ length: 4 }, (_, i) => ({ label: `m${i}`, value: '1' }));
    expect(parsePluginSummary({ ...valid, metrics })).toBeNull();
  });

  it('rejects overlong strings', () => {
    expect(parsePluginSummary({ ...valid, name: 'x'.repeat(81) })).toBeNull();
    expect(parsePluginSummary({ ...valid, abbr: 'ABCD' })).toBeNull();
  });

  it.each([
    'https://evil.example/',
    '//evil.example',
    'javascript:alert(1)',
    '/a\\b',
    'docker',
    '/a\nb',
  ])('rejects link %j', (href) => {
    expect(isRelativeLink(href)).toBe(false);
    expect(parsePluginSummary({ ...valid, link: { label: 'x', href } })).toBeNull();
  });

  it('accepts relative links', () => {
    expect(isRelativeLink('/docker?tab=logs')).toBe(true);
  });

  it('drops invalid entries instead of failing', () => {
    expect(parseSummaries([valid, { nope: 1 }, 'x'])).toEqual([valid]);
    expect(parseSummaries('garbage')).toEqual([]);
  });

  it('validates recent actions', () => {
    const ok = {
      at: '2026-01-01T10:00:00Z',
      plugin: 'Docker',
      action: 'Restart',
      result: 'success',
    };
    expect(
      parseRecentActions([ok, { ...ok, at: 'yesterday' }, { ...ok, result: 'maybe' }]),
    ).toEqual([ok]);
  });
});

describe('card state', () => {
  const summary = parsePluginSummary(valid) as PluginSummary;

  it('maps summaries to states', () => {
    expect(cardState(summary)).toBe('connected');
    expect(cardState({ ...summary, status: 'warning' })).toBe('warning');
    expect(cardState({ ...summary, status: 'not-configured' })).toBe('not-configured');
    expect(cardState(null)).toBe('not-configured');
    expect(cardState(undefined)).toBe('not-configured');
  });

  it('needsAttention keeps only warnings', () => {
    const warn = { ...summary, id: 'w', status: 'warning' as const };
    expect(needsAttention([summary, warn])).toEqual([warn]);
  });

  it('renders connected card with badge text and metrics', () => {
    const html = renderToStaticMarkup(
      createElement(PluginSummaryCard, { name: 'Docker', summary }),
    );
    expect(html).toContain('Connected');
    expect(html).toContain('Open Docker');
    expect(html).not.toContain('Set up in settings');
  });

  it('renders warning card with text, not only colour', () => {
    const html = renderToStaticMarkup(
      createElement(PluginSummaryCard, {
        name: 'Docker',
        summary: { ...summary, status: 'warning' },
      }),
    );
    expect(html).toContain('Warning');
  });

  it('renders the dimmed card for plugins without summary', () => {
    const html = renderToStaticMarkup(createElement(PluginSummaryCard, { name: 'Proxmox' }));
    expect(html).toContain('Set up in settings');
    expect(html).toContain('href="/settings/plugins"');
    expect(html).toContain('text-text-faint');
    expect(html).not.toContain('opacity');
  });

  it('renders at most three metrics', () => {
    const many = {
      ...summary,
      metrics: Array.from({ length: 5 }, (_, i) => ({ label: `m${i}`, value: '1' })),
    };
    const html = renderToStaticMarkup(
      createElement(PluginSummaryCard, { name: 'D', summary: many }),
    );
    expect(html.match(/<dt/g)).toHaveLength(3);
  });

  it('escapes plugin text', () => {
    const evil = { ...summary, name: '<script>alert(1)</script>' };
    const html = renderToStaticMarkup(
      createElement(PluginSummaryCard, { name: 'x', summary: evil }),
    );
    expect(html).not.toContain('<script>');
  });
});
