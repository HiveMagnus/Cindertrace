import { describe, expect, it, vi } from "vitest";
import {
  securityFusionEventSchema,
  type HiveAuditRecord,
  type SecurityFusionEvent,
} from "@cindertrace/contracts";
import {
  OathweaveTokenCache,
  auditGapEvent,
  auditRecordEvent,
  auditStartCursor,
  carryPlainCheckpoint,
  configuredAuditSources,
  pollAuditProduct,
  auditSeverity,
  embermendSignal,
  oathweaveTokenUrl,
  pollAuditSource,
  readAuditExportConfig,
  type AuditSourceConfig,
  type ClientCredentials,
} from "./audit-export.js";

const result = (body: unknown, status = 200) => ({
  response: new Response(null, { status }),
  body: new TextEncoder().encode(JSON.stringify(body)),
});

type Stub = (input: string | URL, init?: RequestInit) => Promise<{ response: Response; body: Uint8Array }>;
/** A token cache whose token endpoint is the given stub, reached through fetch as hive-common does. */
const cacheFor = (stub: Stub, now?: () => number) =>
  new OathweaveTokenCache({
    fetch: async (input, init) => {
      const { response, body } = await stub(String(input), init);
      return new Response(body, { status: response.status });
    },
    ...(now ? { now } : {}),
  });

const credentials: ClientCredentials = {
  tokenUrl: "https://iam.example.com/api/v1/oauth/token",
  clientId: "cindertrace-audit",
  clientSecret: "fixture-client-credential",
};

const config: AuditSourceConfig = {
  source: "hivemem",
  key: "hivemem",
  url: "https://hivemem.example.com/v1/audit/export",
  audience: "hivemem",
  scope: "hivemem:audit:read",
  credentials,
};

function record(n: number, overrides: Partial<HiveAuditRecord> = {}): HiveAuditRecord {
  return {
    id: `hivemem:audit:${n}`,
    product: "hivemem",
    occurredAt: `2026-11-12T10:00:${String(n % 60).padStart(2, "0")}Z`,
    action: "memory.create",
    outcome: "success",
    actor: { type: "service", id: "svc-writer" },
    details: {},
    ...overrides,
  };
}

describe("audit export configuration", () => {
  const base = {
    SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL: "https://iam.example.com",
    SECURITY_COLLECTOR_AUDIT_CLIENT_ID: "cindertrace-audit",
    SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET: "fixture-client-credential",
  };
  it("is off without sources", () => {
    expect(readAuditExportConfig({})).toBeNull();
    expect(() =>
      readAuditExportConfig({ SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET: "x" }),
    ).toThrow("SOURCES_JSON");
  });
  it("reads sources, defaults the scope and shares one client", () => {
    const sources = readAuditExportConfig({
      ...base,
      SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify([
        { source: "hivemem", url: "https://hivemem.example.com/v1/audit/export", audience: "hivemem" },
        {
          source: "embermend",
          url: "https://embermend.example.com/api/v1/audit/export",
          audience: "embermend",
          scope: "embermend:audit:read",
        },
        { source: "proser", url: "https://proser.example.com/api/v1/audit/export", audience: "proser" },
      ]),
    })!;
    expect(sources.map((s) => [s.source, s.scope])).toEqual([
      ["hivemem", "hivemem:audit:read"],
      ["embermend", "embermend:audit:read"],
      ["proser", "proser:audit:read"],
    ]);
    expect(sources[0]!.credentials).toEqual(credentials);
    expect(sources[1]!.credentials).toBe(sources[0]!.credentials);
  });
  it("reads secret files and per-source clients", () => {
    const files: Record<string, string> = {
      "/run/secrets/shared": "shared-credential\n",
      "/run/secrets/skills": "skills-credential\n",
    };
    const sources = readAuditExportConfig(
      {
        SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL: "https://iam.example.com/api/v1/",
        SECURITY_COLLECTOR_AUDIT_CLIENT_ID: "cindertrace-audit",
        SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET_FILE: "/run/secrets/shared",
        SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify([
          { source: "hivemem", url: "https://m.example.com/v1/audit/export", audience: "hivemem" },
          {
            source: "hiveskills",
            url: "https://s.example.com/v1/audit/export",
            audience: "hiveskills",
            clientId: "cindertrace-skills-audit",
            clientSecretFile: "/run/secrets/skills",
          },
        ]),
      },
      (path) => files[path]!,
    )!;
    expect(sources[0]!.credentials.clientSecret).toBe("shared-credential");
    expect(sources[0]!.credentials.tokenUrl).toBe(credentials.tokenUrl);
    expect(sources[1]!.credentials).toMatchObject({
      clientId: "cindertrace-skills-audit",
      clientSecret: "skills-credential",
    });
  });
  it.each([
    [[{ source: "magnus", url: "https://x.example.com", audience: "a" }], "source must be one of"],
    [[{ source: "hivemem", url: "http://x.example.com", audience: "a" }], "HTTPS"],
    [[{ source: "hivemem", url: "https://u:p@x.example.com", audience: "a" }], "HTTPS"],
    [[{ source: "hivemem", url: "https://x.example.com" }], "audience"],
    [
      [
        { source: "hivemem", url: "https://x.example.com", audience: "a" },
        { source: "hivemem", url: "https://y.example.com", audience: "a" },
      ],
      "twice",
    ],
  ])("rejects %j", (sources, message) => {
    expect(() =>
      readAuditExportConfig({ ...base, SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify(sources) }),
    ).toThrow(message);
  });
  it("keeps a source without installationId exactly as before", () => {
    const [source] = readAuditExportConfig({
      ...base,
      SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify([
        { source: "hivemem", url: "https://hivemem.example.com/v1/audit/export", audience: "hivemem" },
      ]),
    })!;
    // The checkpoint key is the source itself, so a stored `hivemem` cursor keeps working.
    expect(source).toEqual({ ...config, url: "https://hivemem.example.com/v1/audit/export" });
    expect(source).not.toHaveProperty("installationId");
  });
  it("pulls one product from several installations, each under its own key", () => {
    const sources = readAuditExportConfig({
      ...base,
      SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify([
        { source: "hivemem", url: "https://hivemem.example.com/v1/audit/export", audience: "hivemem" },
        { source: "hivemem", installationId: "srv-a", url: "https://a.example.com/v1/audit/export", audience: "hivemem@srv-a" },
        { source: "hivemem", installationId: "srv-b", url: "https://b.example.com/v1/audit/export", audience: "hivemem@srv-b" },
        { source: "chattermost", installationId: "srv-a", url: "https://a.example.com/api/v1/audit/export", audience: "chattermost@srv-a" },
        { source: "emberfold", installationId: "srv-a", url: "https://a.example.com/emberfold/v1/audit/export", audience: "emberfold@srv-a" },
      ]),
    })!;
    expect(sources.map((s) => [s.key, s.installationId, s.scope])).toEqual([
      ["hivemem", undefined, "hivemem:audit:read"],
      ["srv-a:hivemem", "srv-a", "hivemem:audit:read"],
      ["srv-b:hivemem", "srv-b", "hivemem:audit:read"],
      ["srv-a:chattermost", "srv-a", "chattermost:audit:read"],
      ["srv-a:emberfold", "srv-a", "emberfold:audit:read"],
    ]);
  });
  it.each([
    [
      [
        { source: "hivemem", installationId: "srv-a", url: "https://x.example.com", audience: "hivemem@srv-a" },
        { source: "hivemem", installationId: "srv-a", url: "https://y.example.com", audience: "hivemem@srv-a" },
      ],
      "configured twice for installation srv-a",
    ],
    // A token for one Agent server must not be asked for, or accepted, for another.
    [[{ source: "hivemem", installationId: "srv-a", url: "https://x.example.com", audience: "hivemem" }], "audience must be hivemem@srv-a"],
    [[{ source: "hivemem", installationId: "srv-a", url: "https://x.example.com", audience: "hivemem@srv-b" }], "audience must be hivemem@srv-a"],
    [[{ source: "chattermost", installationId: "srv-a", url: "https://x.example.com", audience: "hivemem@srv-a" }], "audience must be chattermost@srv-a"],
    // One export read under two sources would ingest everything twice.
    [
      [
        { source: "hivemem", url: "https://x.example.com/v1/audit/export", audience: "hivemem" },
        { source: "hivemem", installationId: "srv-a", url: "https://x.example.com/v1/audit/export", audience: "hivemem@srv-a" },
      ],
      "url is configured for another source",
    ],
    [
      [
        { source: "hivemem", installationId: "srv-a", url: "https://x.example.com/v1/audit/export", audience: "hivemem@srv-a" },
        { source: "hivemem", installationId: "srv-b", url: "https://X.example.com/v1/audit/export", audience: "hivemem@srv-b" },
      ],
      "url is configured for another source",
    ],
    [[{ source: "hivemem", installationId: "Srv-A", url: "https://x.example.com", audience: "a" }], "installationId"],
    [[{ source: "hivemem", installationId: "srv:a", url: "https://x.example.com", audience: "a" }], "installationId"],
    [[{ source: "hivemem", installationId: "a".repeat(65), url: "https://x.example.com", audience: "a" }], "installationId"],
    [[{ source: "hivemem", installationId: 7, url: "https://x.example.com", audience: "a" }], "installationId"],
  ])("rejects installation sources %j", (sources, message) => {
    expect(() =>
      readAuditExportConfig({ ...base, SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify(sources) }),
    ).toThrow(message);
  });
  it("keeps the older ChatterMost export's cursor apart from a ChatterMost audit source", () => {
    const json = (installationId?: string) =>
      JSON.stringify([{ source: "chattermost", ...(installationId ? { installationId } : {}), url: "https://chat.example.com/api/v1/audit/export", audience: installationId ? `chattermost@${installationId}` : "chattermost" }]);
    const legacy = { CHATTERMOST_SECURITY_EXPORT_URL: "https://chat.example.com/api/v4/security/events" };
    expect(() => readAuditExportConfig({ ...base, ...legacy, SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: json() })).toThrow(
      "conflicts with CHATTERMOST_SECURITY_EXPORT_URL",
    );
    expect(readAuditExportConfig({ ...base, ...legacy, SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: json("srv-a") })![0]!.key).toBe("srv-a:chattermost");
    expect(readAuditExportConfig({ ...base, SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: json() })![0]!.key).toBe("chattermost");
  });
  it("serves the source list through one function", async () => {
    const sources = readAuditExportConfig({
      ...base,
      SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: JSON.stringify([{ source: "hivemem", url: "https://x.example.com", audience: "a" }]),
    });
    expect(await configuredAuditSources(sources)()).toEqual(sources);
    expect(await configuredAuditSources(null)()).toEqual([]);
  });
  it("requires one client secret", () => {
    const json = JSON.stringify([{ source: "hivemem", url: "https://x.example.com", audience: "a" }]);
    expect(() =>
      readAuditExportConfig({
        ...base,
        SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET: undefined,
        SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: json,
      }),
    ).toThrow("secret is missing");
    expect(() =>
      readAuditExportConfig({
        ...base,
        SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET_FILE: "/x",
        SECURITY_COLLECTOR_AUDIT_SOURCES_JSON: json,
      }),
    ).toThrow("not both");
    expect(oathweaveTokenUrl("https://iam.example.com/")).toBe(credentials.tokenUrl);
    expect(() => oathweaveTokenUrl("http://iam.example.com")).toThrow("HTTPS");
    expect(() => oathweaveTokenUrl("https://iam.example.com/#x")).toThrow("query or fragment");
  });
});

describe("HiveAuditRecord mapping", () => {
  it.each([
    ["memory.read", "success", "info"],
    ["memory.create", "success", "low"],
    ["release.promote", "success", "low"],
    ["memory.delete", "success", "medium"],
    ["project.member.remove", "success", "high"],
    ["role.grant", "success", "high"],
    ["credential.rotate", "success", "high"],
    ["api_key.create", "success", "high"],
    ["memory.read", "failure", "medium"],
    ["memory.create", "failure", "medium"],
    ["memory.delete", "failure", "high"],
    ["token.revoke", "failure", "critical"],
  ] as const)("%s %s is %s", (action, outcome, severity) => {
    expect(auditSeverity(action, outcome)).toBe(severity);
  });

  it("takes an Embermend finding's severity from the finding and its node as the host", () => {
    const finding = (severity: unknown, action = "finding.observed") =>
      auditRecordEvent(record(9, {
        id: "embermend:audit:9",
        product: "embermend",
        action,
        actor: { type: "service", id: "service:scanner" },
        subject: { nodeId: "node-a" },
        details: { severity: severity as string, kind: "vulnerability", priority: 2 },
      }));
    const critical = finding("critical");
    expect(critical.severity).toBe("critical");
    expect(securityFusionEventSchema.parse(critical).entities).toContainEqual({ type: "host", value: "node-a" });
    expect(critical.attributes["nodeId"]).toBe("node-a");
    expect(finding("low", "finding.recurred").severity).toBe("low");
    // Unknown or missing severity falls back to the action terms (finding.observed: low).
    expect(finding("unknown").severity).toBe("low");
    expect(finding(undefined).severity).toBe("low");
    // Another product's details.severity is not trusted for this.
    const other = auditRecordEvent(record(10, { details: { severity: "critical" }, subject: { nodeId: "node-a" } }));
    expect(other.severity).not.toBe("critical");
    expect(other.entities).not.toContainEqual({ type: "host", value: "node-a" });
  });

  it("marks high findings and failed or unknown executions as Embermend security signals on their node", () => {
    const embermend = (n: number, overrides: Partial<HiveAuditRecord>) =>
      record(n, {
        id: `embermend:audit:${n}`,
        product: "embermend",
        actor: { type: "user", id: "operator-1" },
        subject: { nodeId: "node-a" },
        ...overrides,
      });
    const finding = (severity: string, action = "finding.observed") =>
      embermend(20, { action, target: { type: "finding", id: "finding-1" }, details: { severity, kind: "vulnerability" } });
    const execution = (state: string, action = "execution.receipt") =>
      embermend(21, { action, outcome: state === "failed" || state === "unknown" ? "failure" : "success", target: { type: "execution", id: "op-1" }, details: { state } });

    expect(embermendSignal(finding("critical"))).toBe("vulnerable-host");
    expect(embermendSignal(finding("high", "finding.recurred"))).toBe("vulnerable-host");
    expect(embermendSignal(finding("medium"))).toBeUndefined();
    expect(embermendSignal(execution("failed"))).toBe("execution-failed");
    expect(embermendSignal(execution("unknown", "execution.reconciled"))).toBe("execution-unknown");
    expect(embermendSignal(execution("completed"))).toBeUndefined();
    // No node, an invalid node or another product: no signal.
    expect(embermendSignal({ ...finding("critical"), subject: undefined })).toBeUndefined();
    expect(embermendSignal({ ...execution("failed"), subject: { nodeId: "bad node" } })).toBeUndefined();
    expect(embermendSignal({ ...execution("failed"), product: "hivemem", id: "hivemem:audit:21" })).toBeUndefined();

    const vulnerable = securityFusionEventSchema.parse(auditRecordEvent(finding("high")));
    expect(vulnerable).toMatchObject({
      kind: "embermend.finding.observed",
      severity: "high",
      summary: "Embermend high finding finding-1 observed on node node-a",
      attributes: { embermendSignal: "vulnerable-host", nodeId: "node-a" },
    });
    expect(vulnerable.entities).toEqual([{ type: "user", value: "operator-1" }, { type: "host", value: "node-a" }]);
    const failed = securityFusionEventSchema.parse(auditRecordEvent(execution("failed")));
    expect(failed).toMatchObject({ severity: "high", summary: "Embermend execution op-1 on node node-a failed", attributes: { embermendSignal: "execution-failed", executionId: "op-1" } });
    expect(vulnerable.attributes).not.toHaveProperty("executionId");
    // An execution ID outside the plain identifier pattern is not used for coalescing.
    expect(auditRecordEvent({ ...execution("unknown"), target: { type: "execution", id: "op 1\"" } }).attributes).not.toHaveProperty("executionId");
    const unknown = auditRecordEvent(execution("unknown"));
    expect(unknown).toMatchObject({ severity: "high", attributes: { embermendSignal: "execution-unknown", executionId: "op-1" } });
    expect(unknown.summary).toContain("unknown effect and needs reconciliation");
    // Other Embermend records keep the documented mapping and carry no signal.
    const completed = auditRecordEvent(execution("completed"));
    expect(completed.severity).toBe("low");
    expect(completed.attributes).not.toHaveProperty("embermendSignal");
    expect(auditRecordEvent(finding("medium")).attributes).not.toHaveProperty("embermendSignal");
  });

  it("maps a Proser record, including its policy and account actions", () => {
    const proser = (n: number, action: string, overrides: Partial<HiveAuditRecord> = {}) =>
      auditRecordEvent(record(n, {
        id: `proser:audit:${n}`,
        product: "proser",
        action,
        actor: { type: "user", id: "iam:writer", displayName: "Writer" },
        target: { type: "book", id: "12" },
        details: { storedAction: "update" },
        ...overrides,
      }));
    const deleted = proser(1, "book.delete");
    expect(securityFusionEventSchema.parse(deleted)).toEqual(deleted);
    expect(deleted).toMatchObject({
      source: "proser",
      kind: "proser.book.delete",
      severity: "medium",
      summary: "Proser book.delete by user Writer on book 12",
      entities: [{ type: "user", value: "iam:writer", label: "Writer" }],
    });
    expect(proser(2, "book.ai_policy_set").severity).toBe("high");
    expect(proser(3, "account.sessions_revoke", { target: { type: "user", id: "4" } }).severity).toBe("medium");
    const agent = proser(4, "book.plot_thread_mutation", { actor: { type: "service", id: "service:hermes-agent" } });
    expect(agent.entities).toEqual([{ type: "service", value: "service:hermes-agent" }]);
  });

  it("maps a record to a valid event with agent entities from the subject", () => {
    const event = auditRecordEvent(
      record(7, {
        action: "memory.delete",
        actor: { type: "user", id: "user-123", issuer: "https://iam.example.com", displayName: "Op" },
        target: { type: "memory", id: "m-9" },
        subject: { actorId: "ardent-writer", agentRef: "node-1~writer", nodeId: "node-1" },
        details: { count: 1 },
      }),
    );
    expect(securityFusionEventSchema.parse(event)).toEqual(event);
    expect(event).toMatchObject({
      source: "hivemem",
      sourceEventId: "hivemem:audit:7",
      kind: "hivemem.memory.delete",
      observedAt: "2026-11-12T10:00:07.000Z",
      severity: "medium",
      summary: "HiveMem memory.delete by user Op on memory m-9",
      entities: [
        { type: "user", value: "user-123", label: "Op" },
        { type: "agent", value: "actor:ardent-writer" },
      ],
      attributes: {
        product: "hivemem",
        action: "memory.delete",
        outcome: "success",
        actorId: "ardent-writer",
        agentRef: "node-1~writer",
        nodeId: "node-1",
        target: { type: "memory", id: "m-9" },
        details: { count: 1 },
      },
      evidence: [{ sourceLocator: "hivemem:audit:7" }],
    });
    expect(event.eventId).toMatch(/^[0-9a-f]{64}$/);
    expect(auditRecordEvent(record(7)).eventId).toBe(event.eventId);
  });

  it("uses an agent reference, agent actors and ignores malformed subject IDs", () => {
    const byRef = auditRecordEvent(record(1, { subject: { agentRef: "node-1~writer" } }));
    expect(byRef.entities).toContainEqual({ type: "agent", value: "agent-ref:node-1~writer" });
    const agentActor = auditRecordEvent(
      record(2, { actor: { type: "agent", id: "lead" }, subject: { actorId: "lead" } }),
    );
    expect(agentActor.entities).toEqual([{ type: "agent", value: "actor:lead" }]);
    const malformed = auditRecordEvent(
      record(3, { actor: { type: "system", id: "scheduler" }, subject: { actorId: "Not Valid", nodeId: "bad node" } }),
    );
    expect(malformed.entities).toEqual([]);
    expect(malformed.attributes).not.toHaveProperty("actorId");
    expect(malformed.attributes).not.toHaveProperty("nodeId");
    expect(auditRecordEvent(record(4, { outcome: "failure" })).summary).toMatch(/failed$/);
  });
});

function tokenCache(counter: { tokens: number }, now = () => 0) {
  return cacheFor(async (input, init) => {
    expect(String(input)).toBe(credentials.tokenUrl);
    const body = new URLSearchParams(String(init?.body));
    expect(body.get("grant_type")).toBe("client_credentials");
    counter.tokens++;
    return result({ access_token: `token-${counter.tokens}`, expires_in: 300, token_type: "Bearer" });
  }, now);
}

describe("installation stamping", () => {
  const claimed = record(1, { details: { installationId: "srv-evil", installation: "srv-evil" } });
  it("leaves an event read without an installation exactly as before", () => {
    const event = auditRecordEvent(claimed);
    expect(event).toEqual(auditRecordEvent(claimed, undefined));
    expect(event.sourceEventId).toBe("hivemem:audit:1");
    expect(event.attributes).not.toHaveProperty("installationId");
    expect(event.summary).not.toContain("installation");
  });
  it("stamps the collector's installation, scoping the event and source event IDs", () => {
    const plain = auditRecordEvent(claimed);
    const a = securityFusionEventSchema.parse(auditRecordEvent(claimed, "srv-a"));
    const b = auditRecordEvent(claimed, "srv-b");
    expect(a.attributes["installationId"]).toBe("srv-a");
    expect(b.attributes["installationId"]).toBe("srv-b");
    // A value claimed inside the record stays in its details and never becomes the installation.
    expect(a.attributes["details"]).toEqual({ installationId: "srv-evil", installation: "srv-evil" });
    expect(new Set([plain.eventId, a.eventId, b.eventId]).size).toBe(3);
    expect(a.sourceEventId).toBe("srv-a:hivemem:audit:1");
    expect(a.evidence).toEqual([{ sourceLocator: "srv-a:hivemem:audit:1", mediaType: "application/json" }]);
    expect(a.summary).toBe(`${plain.summary} (installation srv-a)`);
  });
  it("maps ChatterMost and Emberfold records", () => {
    const chat = auditRecordEvent({
      id: "chattermost:audit:7",
      product: "chattermost",
      occurredAt: "2026-12-10T10:00:00Z",
      action: "session.login_failed",
      outcome: "failure",
      actor: { type: "user", id: "unknown" },
      target: { type: "session" },
      details: { reason: "bad_password" },
    }, "srv-a");
    expect(securityFusionEventSchema.parse(chat)).toMatchObject({
      source: "chattermost", kind: "chattermost.session.login_failed", severity: "medium",
      summary: "ChatterMost session.login_failed by user unknown on session failed (installation srv-a)",
    });
    const fold = auditRecordEvent({
      id: "emberfold:audit:0123456789ab.4",
      product: "emberfold",
      occurredAt: "2026-12-10T10:00:00Z",
      action: "context.recall",
      outcome: "success",
      actor: { type: "service", id: "ardent-example" },
      target: { type: "operation", id: "/v1/recall" },
      details: { auth: "oathweave", status: 200 },
    });
    expect(securityFusionEventSchema.parse(fold)).toMatchObject({
      source: "emberfold", kind: "emberfold.context.recall", severity: "info",
      entities: [{ type: "service", value: "ardent-example" }],
    });
  });
});

describe("Oathweave token cache", () => {
  it("caches until shortly before expiry", async () => {
    let clock = 0;
    const counter = { tokens: 0 };
    const cache = tokenCache(counter, () => clock);
    expect(await cache.token(credentials, "hivemem", "hivemem:audit:read")).toBe("token-1");
    clock = 239_000;
    expect(await cache.token(credentials, "hivemem", "hivemem:audit:read")).toBe("token-1");
    // Past 80 % of its lifetime the token is replaced in the background while still served.
    clock = 240_000;
    expect(await cache.token(credentials, "hivemem", "hivemem:audit:read")).toBe("token-1");
    await vi.waitFor(async () =>
      expect(await cache.token(credentials, "hivemem", "hivemem:audit:read")).toBe("token-2"),
    );
    expect(await cache.token(credentials, "hiveskills", "hiveskills:audit:read")).toBe("token-3");
    expect(counter.tokens).toBe(3);
  });
  it("refuses an http token URL", async () => {
    const counter = { tokens: 0 };
    await expect(
      tokenCache(counter).token({ ...credentials, tokenUrl: "http://iam.example.com/api/v1/oauth/token" }, "hivemem", "s"),
    ).rejects.toThrow("https");
    expect(counter.tokens).toBe(0);
  });
  it("shares one in-flight request and rejects a token for another audience", async () => {
    const counter = { tokens: 0 };
    const cache = tokenCache(counter);
    await Promise.all([1, 2, 3].map(() => cache.token(credentials, "hivemem", "s")));
    expect(counter.tokens).toBe(1);
    const jwt = (aud: string) =>
      ["e30", Buffer.from(JSON.stringify({ aud })).toString("base64url"), "sig"].join(".");
    const audienceCheck = cacheFor(async () => result({ access_token: jwt("embermend") }));
    await expect(audienceCheck.token(credentials, "hivemem", "s")).rejects.toThrow("audience");
    const ok = cacheFor(async () => result({ access_token: jwt("hivemem") }));
    await expect(ok.token(credentials, "hivemem", "s")).resolves.toBe(jwt("hivemem"));
    const refused = cacheFor(async () => result({ error: "invalid_client" }, 401));
    await expect(refused.token(credentials, "hivemem", "s")).rejects.toThrow(
      "Oathweave token endpoint returned 401",
    );
  });
});

describe("pollAuditSource", () => {
  function server(pages: Record<string, { data: unknown[]; nextCursor: string | null }>) {
    const calls: Array<{ after: string | null; limit: string | null; auth: string }> = [];
    return {
      calls,
      request: async (input: string | URL, init?: RequestInit) => {
        const url = new URL(input);
        if (url.pathname === "/api/v1/oauth/token")
          return result({ access_token: "fresh", expires_in: 300 });
        const after = url.searchParams.get("after");
        calls.push({
          after,
          limit: url.searchParams.get("limit"),
          auth: (init?.headers as Record<string, string>)["authorization"]!,
        });
        return result(pages[after ?? ""] ?? { data: [], nextCursor: null });
      },
    };
  }

  it("resumes from the stored cursor and advances page by page", async () => {
    const stub = server({
      c1: { data: [record(2), record(3), record(3)], nextCursor: "c3" },
      c3: { data: [record(4)], nextCursor: "c4" },
    });
    const events: SecurityFusionEvent[] = [];
    const cursors: string[] = [];
    const stats = { records: 0, pages: 0 };
    await pollAuditSource({
      config,
      tokens: cacheFor(stub.request),
      cursor: "c1",
      setCursor: (cursor) => cursors.push(cursor),
      request: stub.request,
      enqueue: (event) => events.push(event) > 0,
      stats,
    });
    // Three pages fetched (the last one empty), three distinct records queued.
    expect(stats).toEqual({ records: 3, pages: 3 });
    expect(stub.calls.map((c) => [c.after, c.limit])).toEqual([
      ["c1", "200"],
      ["c3", "200"],
      ["c4", "200"],
    ]);
    expect(events.map((e) => e.sourceEventId)).toEqual([
      "hivemem:audit:2",
      "hivemem:audit:3",
      "hivemem:audit:4",
    ]);
    // A repeated record is queued once; the empty page (null) leaves the checkpoint at c4.
    expect(cursors).toEqual(["c3", "c4"]);
  });

  it("starts without after= and stops at the page budget", async () => {
    const stub = server({
      "": { data: [record(1)], nextCursor: "a" },
      a: { data: [record(2)], nextCursor: "b" },
      b: { data: [record(3)], nextCursor: "c" },
    });
    const cursors: string[] = [];
    await pollAuditSource({
      config,
      tokens: cacheFor(stub.request),
      cursor: undefined,
      setCursor: (cursor) => cursors.push(cursor),
      request: stub.request,
      enqueue: () => true,
      maxPages: 2,
    });
    expect(stub.calls.map((c) => c.after)).toEqual([null, "a"]);
    expect(cursors).toEqual(["a", "b"]);
  });

  it("holds the checkpoint when the queue is full or a record is malformed, without logging contents", async () => {
    const full = server({ "": { data: [record(1)], nextCursor: "a" } });
    const cursors: string[] = [];
    await expect(
      pollAuditSource({
        config,
        tokens: cacheFor(full.request),
        cursor: undefined,
        setCursor: (cursor) => cursors.push(cursor),
        request: full.request,
        enqueue: () => false,
      }),
    ).rejects.toThrow("checkpoint held");
    const secretDetail = "do-not-log-this-detail";
    const bad = server({
      "": {
        data: [record(1), { ...record(2), outcome: secretDetail }, record(3, { product: "embermend" })],
        nextCursor: "a",
      },
    });
    const queued: SecurityFusionEvent[] = [];
    const error = await pollAuditSource({
      config,
      tokens: cacheFor(bad.request),
      cursor: undefined,
      setCursor: (cursor) => cursors.push(cursor),
      request: bad.request,
      enqueue: (event) => queued.push(event) > 0,
    }).catch((caught: Error) => caught);
    expect(String(error)).toContain("record 1 is not HiveAuditRecord v1 (outcome)");
    expect(String(error)).not.toContain(secretDetail);
    expect(queued).toEqual([]);
    expect(cursors).toEqual([]);
    const foreign = server({
      "": { data: [{ ...record(1), id: "embermend:audit:1", product: "embermend" }], nextCursor: null },
    });
    await expect(
      pollAuditSource({
        config,
        tokens: cacheFor(foreign.request),
        cursor: undefined,
        setCursor: () => undefined,
        request: foreign.request,
        enqueue: () => true,
      }),
    ).rejects.toThrow("names another product");
  });

  it("refreshes a refused token once", async () => {
    let tokens = 0;
    const seen: string[] = [];
    const request = async (input: string | URL, init?: RequestInit) => {
      const url = new URL(input);
      if (url.pathname === "/api/v1/oauth/token")
        return result({ access_token: `t${++tokens}`, expires_in: 900 });
      const auth = (init?.headers as Record<string, string>)["authorization"]!;
      seen.push(auth);
      return auth === "Bearer t1" ? result({ error: "expired" }, 401) : result({ data: [record(1)], nextCursor: null });
    };
    const cache = cacheFor(request);
    await pollAuditSource({ config, tokens: cache, cursor: undefined, setCursor: () => undefined, request, enqueue: () => true });
    expect(seen).toEqual(["Bearer t1", "Bearer t2"]);
    // Still refused after one refresh: fail rather than loop.
    const always = async (input: string | URL) =>
      new URL(input).pathname === "/api/v1/oauth/token"
        ? result({ access_token: `t${++tokens}` })
        : result({}, 401);
    await expect(
      pollAuditSource({
        config,
        tokens: cacheFor(always),
        cursor: undefined,
        setCursor: () => undefined,
        request: always,
        enqueue: () => true,
      }),
    ).rejects.toThrow("hivemem audit export returned 401");
  });
});

describe("pollAuditProduct", () => {
  const installation = (installationId: string): AuditSourceConfig => ({
    ...config,
    installationId,
    key: `${installationId}:hivemem`,
    url: `https://${installationId}.example.com/v1/audit/export`,
    audience: `hivemem@${installationId}`,
  });
  /** Each installation serves the same record IDs, as two separate HiveMem installations would. */
  function fleet(failing: Set<string> = new Set()) {
    const calls: Array<{ host: string; after: string | null }> = [];
    const request = async (input: string | URL) => {
      const url = new URL(input);
      if (url.pathname === "/api/v1/oauth/token") return result({ access_token: "fresh", expires_in: 300 });
      const after = url.searchParams.get("after");
      calls.push({ host: url.host, after });
      if (failing.has(url.host)) return result({ error: "unavailable" }, 503);
      return result(after === "c2" ? { data: [], nextCursor: null } : { data: [record(1), record(2)], nextCursor: "c2" });
    };
    return { calls, request };
  }

  it("polls each installation from its own cursor and keeps their events apart", async () => {
    const stub = fleet();
    const cursors = new Map([["hivemem", "legacy"], ["srv-a:hivemem", "c0"]]);
    const events: SecurityFusionEvent[] = [];
    const stats = { records: 0, pages: 0 };
    await pollAuditProduct({
      configs: [installation("srv-a"), installation("srv-b")],
      tokens: cacheFor(stub.request),
      cursors,
      request: stub.request,
      enqueue: (event) => events.push(event) > 0,
      stats,
    });
    expect(stub.calls.filter((c) => c.host === "srv-a.example.com").map((c) => c.after)).toEqual(["c0", "c2"]);
    // A new installation starts from its beginning, never from the plain source's cursor.
    expect(stub.calls.filter((c) => c.host === "srv-b.example.com").map((c) => c.after)).toEqual([null, "c2"]);
    expect(Object.fromEntries(cursors)).toEqual({ hivemem: "legacy", "srv-a:hivemem": "c2", "srv-b:hivemem": "c2" });
    expect(stats).toEqual({ records: 4, pages: 4 });
    expect(new Set(events.map((e) => e.eventId)).size).toBe(4);
    expect(events.map((e) => e.attributes["installationId"]).sort()).toEqual(["srv-a", "srv-a", "srv-b", "srv-b"]);
  });

  it("lets one installation fail without holding another, naming each failure", async () => {
    const stub = fleet(new Set(["srv-b.example.com", "srv-c.example.com"]));
    const cursors = new Map<string, string>();
    const events: SecurityFusionEvent[] = [];
    await expect(
      pollAuditProduct({
        configs: [installation("srv-a"), installation("srv-b"), installation("srv-c")],
        tokens: cacheFor(stub.request),
        cursors,
        request: stub.request,
        enqueue: (event) => events.push(event) > 0,
      }),
    ).rejects.toThrow(
      "hivemem (installation srv-b) audit export returned 503; hivemem (installation srv-c) audit export returned 503",
    );
    expect(Object.fromEntries(cursors)).toEqual({ "srv-a:hivemem": "c2" });
    expect(events).toHaveLength(2);
  });

  it("fails a product with one source with that source's own error, as before", async () => {
    const stub = fleet(new Set(["hivemem.example.com"]));
    await expect(
      pollAuditProduct({ configs: [config], tokens: cacheFor(stub.request), cursors: new Map(), request: stub.request, enqueue: () => true }),
    ).rejects.toThrow(/^hivemem audit export returned 503$/);
  });
});

describe("switching exports and installations", () => {
  const encoded = (id: number) => Buffer.from(JSON.stringify({ i: id })).toString("base64url");
  it("reads the older ChatterMost export's numeric checkpoint as the audit export's cursor", () => {
    expect(auditStartCursor({ source: "chattermost" }, "1234")).toBe(encoded(1234));
    expect(auditStartCursor({ source: "chattermost" }, encoded(7))).toBe(encoded(7));
    expect(auditStartCursor({ source: "chattermost" }, undefined)).toBeUndefined();
    // Other products' cursors are theirs, whatever they look like.
    expect(auditStartCursor({ source: "hivemem" }, "1234")).toBe("1234");
  });

  it("carries a plain checkpoint only for an explicit migration of the sole source", () => {
    const at = (installationId?: string, carryLegacyCheckpoint?: true): AuditSourceConfig => ({
      ...config,
      ...(installationId ? { installationId, key: `${installationId}:hivemem`, audience: `hivemem@${installationId}` } : {}),
      ...(carryLegacyCheckpoint ? { carryLegacyCheckpoint } : {}),
    });
    const cursors = new Map([["hivemem", "c9"]]);
    expect(carryPlainCheckpoint([at("srv-a")], cursors)).toBeUndefined();
    expect(Object.fromEntries(cursors)).toEqual({ hivemem: "c9" });
    expect(carryPlainCheckpoint([at("srv-a", true)], cursors)).toBe("srv-a:hivemem");
    expect(Object.fromEntries(cursors)).toEqual({ hivemem: "c9", "srv-a:hivemem": "c9" });
    // Never over a checkpoint of its own, never when it is unclear which installation it was.
    expect(carryPlainCheckpoint([at("srv-a", true)], new Map([["hivemem", "c9"], ["srv-a:hivemem", "c3"]]))).toBeUndefined();
    const two = new Map([["hivemem", "c9"]]);
    expect(carryPlainCheckpoint([at("srv-a", true), at("srv-b")], two)).toBeUndefined();
    expect(carryPlainCheckpoint([at(), at("srv-a", true)], two)).toBeUndefined();
    expect(carryPlainCheckpoint([at()], two)).toBeUndefined();
    expect(Object.fromEntries(two)).toEqual({ hivemem: "c9" });
  });

  it("turns a 410 into a gap event and resumes where the product says, once per poll", async () => {
    const calls: Array<string | null> = [];
    const request = async (input: string | URL) => {
      const url = new URL(input);
      if (url.pathname === "/api/v1/oauth/token") return result({ access_token: "fresh", expires_in: 300 });
      const after = url.searchParams.get("after");
      calls.push(after);
      if (after === "old") return result({ code: "CURSOR_EXPIRED", reason: "retention", earliest_available_cursor: "c5" }, 410);
      if (after === "c5") return result({ data: [record(6)], nextCursor: "c6" });
      return result({ data: [], nextCursor: null });
    };
    const events: SecurityFusionEvent[] = [];
    const cursors: string[] = [];
    const installed = { ...config, installationId: "srv-a", key: "srv-a:hivemem", audience: "hivemem@srv-a" };
    await pollAuditSource({ config: installed, tokens: cacheFor(request), cursor: "old", setCursor: (c) => cursors.push(c), request, enqueue: (e) => events.push(e) > 0 });
    expect(calls).toEqual(["old", "c5", "c6"]);
    expect(cursors).toEqual(["c5", "c6"]);
    const gap = securityFusionEventSchema.parse(events[0]);
    expect(gap).toMatchObject({
      source: "hivemem", kind: "hivemem.audit.export_gap", severity: "medium",
      attributes: { auditGap: true, reason: "retention", installationId: "srv-a" },
    });
    expect(gap.summary).toContain("(installation srv-a)");
    expect(events[1]!.sourceEventId).toBe("srv-a:hivemem:audit:6");
    // The same gap reported again is the same event.
    expect(auditGapEvent(installed, "old", "c5", "retention").eventId).toBe(gap.eventId);
    expect(auditGapEvent(installed, "old", "c5", "restarted").severity).toBe("low");

    // A second 410 in one poll, or one without a cursor to resume from, holds the checkpoint.
    const stubborn = async (input: string | URL) =>
      new URL(input).pathname === "/api/v1/oauth/token"
        ? result({ access_token: "fresh", expires_in: 300 })
        : result({ code: "CURSOR_EXPIRED", earliest_available_cursor: "again" }, 410);
    await expect(pollAuditSource({ config, tokens: cacheFor(stubborn), cursor: "old", setCursor: () => {}, request: stubborn, enqueue: () => true }))
      .rejects.toThrow("hivemem audit export returned 410");
    const bare = async (input: string | URL) =>
      new URL(input).pathname === "/api/v1/oauth/token" ? result({ access_token: "fresh", expires_in: 300 }) : result({ code: "CURSOR_EXPIRED" }, 410);
    await expect(pollAuditSource({ config, tokens: cacheFor(bare), cursor: "old", setCursor: () => {}, request: bare, enqueue: () => true }))
      .rejects.toThrow("without a cursor to resume from");
  });
});
