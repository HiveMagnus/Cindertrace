import {it,expect,vi} from 'vitest';
import {checkpointedPoll,singleFlight} from './runtime-security.js';
it('retries failed checkpoint recovery before reading any source',async()=>{
 const hydrate=vi.fn().mockRejectedValueOnce(new Error('API starting')).mockResolvedValue(undefined);
 const poll=vi.fn().mockResolvedValue(undefined);
 const run=singleFlight(checkpointedPoll(hydrate,poll));
 await expect(run()).rejects.toThrow('API starting');expect(poll).not.toHaveBeenCalled();
 await run();await run();expect(hydrate).toHaveBeenCalledTimes(2);expect(poll).toHaveBeenCalledTimes(2);
});

import {
  checkpointKey,
  checkpointKeyParts,
  securityFusionEventBatchSchema,
} from '@cindertrace/contracts';
import { OathweaveTokenCache, pollAuditProduct, readAuditExportConfig } from './audit-export.js';

const page = (body: unknown, status = 200) => ({
  response: new Response(null, { status }),
  body: new TextEncoder().encode(JSON.stringify(body)),
});
const auditEnv = (sources: unknown[]) => ({
  SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL: 'https://iam.example.com',
  SECURITY_COLLECTOR_AUDIT_CLIENT_ID: 'cindertrace-audit',
  SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET: 'fixture-client-credential',
  SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify(sources),
});

it('resumes a source without installationId from the checkpoint stored under its plain name', async () => {
  // What the API hands back today: plain source names only.
  const hydrated = { hivemem: 'stored-before-installations' };
  const sources = readAuditExportConfig(auditEnv([
    { source: 'hivemem', url: 'https://hivemem.example.com/v1/audit/export', audience: 'hivemem' },
    { source: 'hivemem', installationId: 'srv-a', url: 'https://srv-a.example.com/v1/audit/export', audience: 'hivemem@srv-a' },
  ]))!;
  const cursors = new Map(Object.entries(hydrated));
  const asked: Array<[string, string | null]> = [];
  const request = async (input: string | URL) => {
    const url = new URL(input);
    if (url.pathname === '/api/v1/oauth/token') return page({ access_token: 'fresh', expires_in: 300 });
    asked.push([url.host, url.searchParams.get('after')]);
    return page({ data: [], nextCursor: null });
  };
  await pollAuditProduct({
    configs: sources,
    tokens: new OathweaveTokenCache({ fetch: async (input) => {
      const { response, body } = await request(String(input));
      return new Response(body, { status: response.status });
    } }),
    cursors,
    request,
    enqueue: () => true,
  });
  expect(asked.sort()).toEqual([
    ['hivemem.example.com', 'stored-before-installations'],
    ['srv-a.example.com', null],
  ]);
  // Caught up: nothing moves, and the plain checkpoint is still the one the API stores and hands back.
  expect(Object.fromEntries(cursors)).toEqual(hydrated);
});

it('keeps plain checkpoint keys valid and adds installation keys beside them', () => {
  expect(checkpointKey('hivemem')).toBe('hivemem');
  expect(checkpointKey('hivemem', 'srv-a')).toBe('srv-a:hivemem');
  expect(checkpointKeyParts('hivemem')).toEqual({ source: 'hivemem' });
  expect(checkpointKeyParts('unifi_ids')).toEqual({ source: 'unifi_ids' });
  expect(checkpointKeyParts('srv-a:hivemem')).toEqual({ source: 'hivemem', installationId: 'srv-a' });
  for (const key of ['srv-a:unifi_ids', 'srv-a:', 'SRV:hivemem', 'a:b:hivemem', 'nothing']) expect(checkpointKeyParts(key)).toBeUndefined();
  const batch = (checkpoints: Record<string, string>) => securityFusionEventBatchSchema.safeParse({
    schemaVersion: '1.0', collectorId: 'collector', sentAt: new Date().toISOString(), checkpoints,
    events: [{ schemaVersion: '1.0', eventId: 'e'.repeat(64), source: 'hivemem', sourceEventId: 'hivemem:audit:1', kind: 'hivemem.memory.create',
      observedAt: new Date().toISOString(), severity: 'low', confidence: 0.9, summary: 'x' }],
  }).success;
  expect(batch({ hivemem: 'c1', unifi_ids: '2026-12-10T00:00:00Z' })).toBe(true);
  expect(batch({ hivemem: 'c1', 'srv-a:hivemem': 'c2', 'srv-b:emberfold': 'c3' })).toBe(true);
  expect(batch({ 'srv-a:netflow': 'c1' })).toBe(false);
});

it('resumes the older ChatterMost export and requires opt-in to carry its checkpoint to an installation', async () => {
  const asked: Array<[string, string | null]> = [];
  const request = async (input: string | URL) => {
    const url = new URL(input);
    if (url.pathname === '/api/v1/oauth/token') return page({ access_token: 'fresh', expires_in: 300 });
    asked.push([url.host, url.searchParams.get('after')]);
    return page({ data: [], nextCursor: null });
  };
  const tokens = new OathweaveTokenCache({ fetch: async (input) => {
    const { response, body } = await request(String(input));
    return new Response(body, { status: response.status });
  } });
  // The older export stored a bare sequence under `chattermost`.
  const switched = readAuditExportConfig(auditEnv([
    { source: 'chattermost', url: 'https://chat.example.com/api/v1/audit/export', audience: 'chattermost' },
  ]))!;
  const cursors = new Map([['chattermost', '1234']]);
  await pollAuditProduct({ configs: switched, tokens, cursors, request, enqueue: () => true });
  const encoded = Buffer.from(JSON.stringify({ i: 1234 })).toString('base64url');
  expect(asked).toEqual([['chat.example.com', encoded]]);
  expect(cursors.get('chattermost')).toBe(encoded);

  // A replacement installation is free to start at the beginning of its own feed.
  asked.length = 0;
  const replacement = readAuditExportConfig(auditEnv([
    { source: 'chattermost', installationId: 'srv-b', url: 'https://srv-b.example.com/api/v1/audit/export', audience: 'chattermost@srv-b' },
  ]))!;
  await pollAuditProduct({ configs: replacement, tokens, cursors, request, enqueue: () => true });
  expect(asked).toEqual([['srv-b.example.com', null]]);
  expect(cursors.has('srv-b:chattermost')).toBe(false);

  // The operator confirms an in-place conversion of the same feed.
  asked.length = 0;
  const moved = readAuditExportConfig(auditEnv([
    { source: 'chattermost', installationId: 'srv-a', carryLegacyCheckpoint: true, url: 'https://chat.example.com/api/v1/audit/export', audience: 'chattermost@srv-a' },
  ]))!;
  await pollAuditProduct({ configs: moved, tokens, cursors, request, enqueue: () => true });
  expect(asked).toEqual([['chat.example.com', encoded]]);
  expect(cursors.get('srv-a:chattermost')).toBe(encoded);
});

it('rejects checkpoint migration when another export uses the plain checkpoint', () => {
  const moving = { source: 'chattermost', installationId: 'srv-a', carryLegacyCheckpoint: true, url: 'https://chat.example.com/api/v1/audit/export', audience: 'chattermost@srv-a' };
  expect(() => readAuditExportConfig({
    ...auditEnv([moving]),
    CHATTERMOST_SECURITY_EXPORT_URL: 'https://legacy.example.com/api/v4/security/events',
  })).toThrow(/plain chattermost checkpoint is in use/);
  expect(() => readAuditExportConfig(auditEnv([
    moving,
    { source: 'chattermost', url: 'https://legacy.example.com/api/v1/audit/export', audience: 'chattermost' },
  ]))).toThrow(/requires exactly one chattermost source/);
});
