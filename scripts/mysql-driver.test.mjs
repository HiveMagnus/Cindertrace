import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

test('Prisma resolves the patched mysql2 driver used by the build tools', () => {
  const api = createRequire(new URL('../services/security-fusion/package.json', import.meta.url));
  const cli = createRequire(api.resolve('prisma/package.json'));
  const { version } = cli('mysql2/package.json');
  const [major, minor] = version.split('.').map(Number);
  assert.ok(major > 3 || major === 3 && minor >= 25, 'GHSA-f763-mv98-7rv9 requires mysql2 3.25.0 or later');
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url)));
  const drivers = Object.entries(lock.packages).filter(([path]) => path.endsWith('/node_modules/mysql2') || path === 'node_modules/mysql2');
  assert.deepEqual([...new Set(drivers.map(([, pkg]) => pkg.version))], [version]);
});
