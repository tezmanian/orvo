import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(join(__dirname, '../app/globals.css'), 'utf8');

function token(name: string): string {
  const match = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6});`).exec(css);
  if (!match) throw new Error(`token --${name} not found as hex in globals.css`);
  return match[1]!;
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0]! + 0.7152 * channels[1]! + 0.0722 * channels[2]!;
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const grounds = ['ground', 'surface', 'sidebar-bg'];

describe('design token contrast (WCAG 2.x)', () => {
  const text = ['text', 'text-muted', 'text-faint', 'signal', 'warning', 'danger', 'stopped'];
  for (const fg of text) {
    for (const bg of grounds) {
      it(`${fg} on ${bg} >= 4.5:1`, () => {
        expect(contrast(token(fg), token(bg))).toBeGreaterThanOrEqual(4.5);
      });
    }
  }

  it('button text on button background >= 4.5:1', () => {
    expect(contrast(token('signal-ink'), token('signal'))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(token('danger-ink'), token('danger'))).toBeGreaterThanOrEqual(4.5);
  });

  for (const bg of grounds) {
    it(`input border on ${bg} >= 3:1`, () => {
      expect(contrast(token('input-border'), token(bg))).toBeGreaterThanOrEqual(3);
    });
  }

  // Active sidebar item and hovered controls: text on the `accent` (line) fill.
  for (const fg of ['text', 'text-muted']) {
    it(`${fg} on line (sidebar active/hover) >= 4.5:1`, () => {
      expect(contrast(token(fg), token('line'))).toBeGreaterThanOrEqual(4.5);
    });
  }

  it('focus ring (signal) on ground >= 3:1', () => {
    expect(contrast(token('signal'), token('ground'))).toBeGreaterThanOrEqual(3);
  });
});
