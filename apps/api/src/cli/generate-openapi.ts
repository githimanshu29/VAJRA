import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { buildOpenApiDocument } from '../openapi.js';

const outputPath = path.resolve(import.meta.dirname, '../../../../docs/api/openapi.json');
await mkdir(path.dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(buildOpenApiDocument(), null, 2)}\n`, 'utf8');
console.log(`Wrote OpenAPI 3.1 contract to ${outputPath}`);
