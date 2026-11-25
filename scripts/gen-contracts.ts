// Writes the generated contract artefacts. Run after changing a contract (and log the decision):
//   npm run contracts:gen
// tests/contracts fail when a generated file is stale.
import { writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FLEET_OPENAPI } from '../src/contracts/fleet-openapi.ts';
import { tokensCss } from '../src/renderer/ui/tokens.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
export const GENERATED: Record<string, () => string> = {
  'docs/fleet-openapi.json': () => `${JSON.stringify(FLEET_OPENAPI, null, 2)}\n`,
  'src/renderer/ui/tokens.css': tokensCss,
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  for (const [file, body] of Object.entries(GENERATED)) {
    writeFileSync(join(root, file), body());
    console.log(`wrote ${file}`);
  }
}
