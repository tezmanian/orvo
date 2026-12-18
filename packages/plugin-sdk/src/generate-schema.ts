import { writeFileSync } from 'node:fs';
import { manifestJsonSchema } from './json-schema.js';

const out = new URL('../schema/manifest.v1.schema.json', import.meta.url);
writeFileSync(out, `${JSON.stringify(manifestJsonSchema(), null, 2)}\n`);
