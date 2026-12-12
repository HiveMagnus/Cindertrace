import { checkpointKey } from "@cindertrace/contracts";
import { createInstallationDirectory, formatLinkAudience, type InstallationDirectory } from "@hivemagnus/hive-common/link";
import { type AuditSourceConfig, type ClientCredentials, readSharedAuditCredentials } from "./audit-export.js";
import { collectorTokenProvider } from "./service-tokens.js";

const exportPaths = {
  // Hive ingress adds /v1 after stripping the HiveMem prefix.
  hivemem: "/api/hivemem/audit/export",
  hiveskills: "/api/hiveskills/v1/audit/export",
  chattermost: "/api/chattermost/api/v1/audit/export",
  emberfold: "/api/emberfold/v1/audit/export",
} as const;

type LinkedProduct = keyof typeof exportPaths;

function isLinkedProduct(product: string): product is LinkedProduct {
  return Object.hasOwn(exportPaths, product);
}

export async function discoverAuditSources(
  directory: InstallationDirectory,
  products: readonly LinkedProduct[],
  credentials: ClientCredentials,
  configured: readonly AuditSourceConfig[],
): Promise<AuditSourceConfig[]> {
  const keys = new Set(configured.map((source) => source.key));
  const urls = new Set(configured.map((source) => source.url));
  const result: AuditSourceConfig[] = [];
  for (const server of await directory.list({ status: "active" })) {
    if (server.status !== "active") continue;
    for (const source of products) {
      if (!server.products.includes(source)) continue;
      if (!server.ca) throw new Error("An active Agent server has no directory CA");
      const key = checkpointKey(source, server.id);
      const url = new URL(exportPaths[source], server.origin).href;
      if (keys.has(key) || urls.has(url))
        throw new Error("The linked directory contains an overlapping audit source");
      if (configured.some((entry) => entry.source === source && entry.carryLegacyCheckpoint))
        throw new Error("Complete the legacy checkpoint transfer before discovering linked sources for this product");
      keys.add(key);
      urls.add(url);
      result.push({ source, installationId: server.id, key, url,
        audience: formatLinkAudience(source, server.id), scope: `${source}:audit:read`, credentials, ca: server.ca });
    }
  }
  return result;
}

export function linkedAuditDiscovery(configured: readonly AuditSourceConfig[], env = process.env) {
  const value = env["SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS"];
  if (value === undefined) return null;
  const products = value.split(",").map((product) => product.trim());
  if (!products.every(isLinkedProduct) || new Set(products).size !== products.length)
    throw new Error("SECURITY_COLLECTOR_AUDIT_LINKED_PRODUCTS needs unique Agent server audit products");
  const credentials = readSharedAuditCredentials(env);
  const tokens = collectorTokenProvider(
    { ...credentials, audience: "oathweave", scope: "iam:installations:read" },
    (status) => `Agent server directory authorization returned ${status}`,
  );
  const directory = createInstallationDirectory({ baseUrl: credentials.tokenUrl.replace(/\/oauth\/token$/, ""), token: tokens.token });
  return { products, list: () => discoverAuditSources(directory, products, credentials, configured) };
}

// An unavailable directory must never abort an external poll or reuse a stale
// Agent list. Return a distinct failure so the caller can report degraded health.
export async function pollDirectory(discovery: Pick<NonNullable<ReturnType<typeof linkedAuditDiscovery>>, "list"> | null) {
  if (!discovery) return [];
  try {
    return await discovery.list();
  } catch {
    return null;
  }
}
