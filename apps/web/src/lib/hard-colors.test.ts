import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

/*
 * Guard: raw colours live only in globals.css (tokens) and the logo. The TOTP
 * QR code is the one documented exception: it must stay black on white, or
 * authenticator apps cannot scan it.
 */
const SRC = join(__dirname, '..');
const ALLOWED = new Set(['app/globals.css', 'components/brand/logo.tsx', 'components/totp-qr.tsx']);

const PALETTE =
  'slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose';
const PATTERNS: [string, RegExp][] = [
  ['hex colour', /#[0-9a-fA-F]{3,8}\b/],
  ['rgb()/hsl()/oklch()', /\b(?:rgba?|hsla?|oklch|oklab|lab|lch)\(/],
  ['tailwind palette class', new RegExp(`\\b[a-z-]+-(?:${PALETTE})-\\d{2,3}\\b`)],
  [
    'black/white class',
    /\b(?:bg|text|border|ring|fill|stroke|from|via|to|divide|outline|shadow)-(?:black|white)\b/,
  ],
  ['gradient', /\bbg-(?:gradient|linear|radial|conic)-/],
];

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.(tsx?|css)$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [path] : [];
  });
}

describe('no hard-coded colours outside the tokens and the logo', () => {
  const files = sourceFiles(SRC).map((path) => relative(SRC, path));

  it('scans the sources', () => {
    expect(files.length).toBeGreaterThan(20);
  });

  for (const file of files.filter((f) => !ALLOWED.has(f))) {
    it(file, () => {
      const text = readFileSync(join(SRC, file), 'utf8');
      for (const [name, pattern] of PATTERNS) {
        expect(pattern.test(text), `${name} in ${file}`).toBe(false);
      }
    });
  }

  it('keeps the QR exception narrow: only black on white', () => {
    const text = readFileSync(join(SRC, 'components/totp-qr.tsx'), 'utf8');
    const hex = text.match(/#[0-9a-fA-F]{3,8}\b/g) ?? [];
    expect(hex).toEqual(['#000']);
    expect(text).toMatch(/Documented exception/);
  });
});
