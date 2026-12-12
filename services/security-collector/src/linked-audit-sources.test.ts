import { describe, expect, it, vi } from "vitest";
import { OathweaveTokenCache, pollAuditProduct, readAuditExportConfig } from "./audit-export.js";
import { discoverAuditSources, linkedAuditDiscovery, pollDirectory } from "./linked-audit-sources.js";

const credentials = {
  tokenUrl: "https://ops.example.com/api/v1/oauth/token",
  clientId: "collector",
  clientSecret: "fixture-collector-not-a-real-secret",
};
const first = {
  id: "agents-one", status: "active", origin: "https://one.example.com",
  products: ["hivemem", "chattermost"], ca: "first-fixture-ca",
};
const second = {
  id: "agents-two", status: "active", origin: "https://two.example.com",
  products: ["hivemem", "hiveskills"], ca: "second-fixture-ca",
};

describe("linked audit discovery", () => {
  it("holds linked polls on startup failure and reads the live directory again on recovery", async () => {
    const list = vi.fn().mockImplementationOnce(() => { throw new Error("directory unavailable"); })
      .mockRejectedValueOnce(new Error("timeout")).mockResolvedValueOnce([]);
    expect(await pollDirectory({ list })).toBeNull();
    expect(await pollDirectory({ list })).toBeNull();
    expect(await pollDirectory({ list })).toEqual([]);
    expect(await pollDirectory(null)).toEqual([]);
  });

  it("uses the active directory, per-server CA, audience and stable checkpoint key", async () => {
    const list = vi.fn().mockResolvedValue([first, second]);
    const sources = await discoverAuditSources({ list }, ["hivemem", "chattermost"], credentials, []);
    expect(list).toHaveBeenCalledWith({ status: "active" });
    expect(sources).toEqual([
      { source: "hivemem", installationId: "agents-one", key: "agents-one:hivemem", url: "https://one.example.com/api/hivemem/audit/export",
        audience: "hivemem@agents-one", scope: "hivemem:audit:read", credentials, ca: first.ca },
      { source: "chattermost", installationId: "agents-one", key: "agents-one:chattermost", url: "https://one.example.com/api/chattermost/api/v1/audit/export",
        audience: "chattermost@agents-one", scope: "chattermost:audit:read", credentials, ca: first.ca },
      { source: "hivemem", installationId: "agents-two", key: "agents-two:hivemem", url: "https://two.example.com/api/hivemem/audit/export",
        audience: "hivemem@agents-two", scope: "hivemem:audit:read", credentials, ca: second.ca },
    ]);
    list.mockResolvedValue([{ ...first, status: "suspended" }, { ...second, origin: "https://new.example.com", ca: "rotated-fixture-ca" }]);
    await expect(discoverAuditSources({ list }, ["hivemem", "chattermost"], credentials, [])).resolves.toEqual([
      { ...sources[2], url: "https://new.example.com/api/hivemem/audit/export", ca: "rotated-fixture-ca" },
    ]);
  });

  it("rejects an unpinned source or two installations sharing an export", async () => {
    const list = vi.fn().mockResolvedValue([{ id: first.id, status: first.status, origin: first.origin, products: first.products }]);
    await expect(discoverAuditSources({ list }, ["hivemem"], credentials, [])).rejects.toThrow(/directory CA/);
    list.mockResolvedValue([first, { ...second, origin: first.origin }]);
    await expect(discoverAuditSources({ list }, ["hivemem"], credentials, [])).rejects.toThrow(/overlapping/);
    list.mockResolvedValue([]);
    await expect(discoverAuditSources({ list }, ["hivemem"], credentials, [])).resolves.toEqual([]);
  });

  it("uses only per-link HTTPS requests for discovered sources and discards tokens for a removed link", async () => {
    const sources = await discoverAuditSources({ list: async () => [first, second] }, ["hivemem"], credentials, []);
    const tokenFetch = vi.fn<typeof fetch>().mockImplementation(async (_input, init) => {
      const audience = new URLSearchParams(String(init?.body)).get("audience");
      return Response.json({ access_token: "fixture-" + audience, expires_in: 900, token_type: "Bearer" });
    });
    const tokens = new OathweaveTokenCache({ fetch: tokenFetch });
    const ordinaryRequest = vi.fn();
    const linkedRequest = vi.fn().mockImplementation((ca: string) => async (input: URL, init: RequestInit) => {
      const source = sources.find((entry) => entry.url.startsWith(input.origin));
      expect(ca).toBe(source?.ca);
      expect(init.redirect).toBe("error");
      expect(new Headers(init.headers).get("authorization")).toBe("Bearer fixture-" + source?.audience);
      return { response: new Response(), body: new TextEncoder().encode('{"data":[],"nextCursor":null}') };
    });
    const options = { configs: sources, tokens, request: ordinaryRequest, cursors: new Map(), enqueue: () => true };
    await expect(pollAuditProduct(options)).rejects.toThrow(/pinned TLS/);
    expect(tokenFetch).not.toHaveBeenCalled();
    await pollAuditProduct({ ...options, linkedRequest });
    expect(ordinaryRequest).not.toHaveBeenCalled();
    expect(tokenFetch).toHaveBeenCalledTimes(2);
    tokens.retain([sources[0]!]);
    await pollAuditProduct({ ...options, linkedRequest });
    expect(tokenFetch).toHaveBeenCalledTimes(3);
  });

  it("requires explicit linked products and audit credentials while preserving standalone configuration", () => {
    const env = {
      SECURITY_COLLECTOR_AUDIT_OATHWEAVE_URL: "https://ops.example.com/api/v1",
      SECURITY_COLLECTOR_AUDIT_CLIENT_ID: credentials.clientId,
      SECURITY_COLLECTOR_AUDIT_CLIENT_SECRET: credentials.clientSecret,
    };
    expect(linkedAuditDiscovery([], {})).toBeNull();
    expect(() => readAuditExportConfig(env)).toThrow(/require SECURITY_COLLECTOR_AUDIT_SOURCES_JSON/);
    const linked = { ...env, SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS: "hivemem,hiveskills" };
    expect(readAuditExportConfig(linked)).toBeNull();
    expect(linkedAuditDiscovery([], linked)?.products).toEqual(["hivemem", "hiveskills"]);
    expect(() => linkedAuditDiscovery([], { ...linked, SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS: "cindertrace" })).toThrow(/unique Agent server audit products/);
    expect(() => linkedAuditDiscovery([], { SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS: "hivemem" })).toThrow(/OATHWEAVE_URL/);
  });
});
