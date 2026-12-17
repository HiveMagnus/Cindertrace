import { expect, it } from "vitest";
import {
  configuredCollectorCredentials,
  currentCollectorCredentials,
  MIN_COLLECTOR_SECRET_LENGTH,
} from "./security-fusion-ingest.js";

const registry = (secret: string | { secret: string }) => ({
  SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON: JSON.stringify({ "collector-a": secret }),
});

it("refuses a collector secret shorter than 32 characters in either setting", () => {
  expect(MIN_COLLECTOR_SECRET_LENGTH).toBe(32);
  for (const length of [16, 31]) {
    const short = "f".repeat(length);
    expect(() => configuredCollectorCredentials(registry(short))).toThrow("at least 32 characters");
    expect(() => configuredCollectorCredentials(registry({ secret: short }))).toThrow("at least 32 characters");
    expect(() => configuredCollectorCredentials({ SECURITY_FUSION_INGEST_SECRET: short })).toThrow("shorter than 32");
  }
});

it("accepts the secrets the installers generate", () => {
  // `npm run init` and the suite installer both write 64 hexadecimal characters.
  const generated = "f".repeat(64);
  expect(configuredCollectorCredentials(registry(generated)).get("collector-a")?.secret).toBe(generated);
  expect(configuredCollectorCredentials(registry({ secret: "f".repeat(32) })).size).toBe(1);
  expect(
    configuredCollectorCredentials({ SECURITY_FUSION_INGEST_SECRET: generated }).get("magnus-security-collector")?.secret,
  ).toBe(generated);
});

it("parses the credentials again only when a setting changes", () => {
  const env: NodeJS.ProcessEnv = { ...registry("a".repeat(64)), SECURITY_FUSION_DATA_CLASSIFICATION: "internal" };
  const first = currentCollectorCredentials(env);
  expect(currentCollectorCredentials({ ...env })).toBe(first);
  env["SECURITY_FUSION_COLLECTOR_CREDENTIALS_JSON"] = JSON.stringify({ "collector-b": "b".repeat(64) });
  const changed = currentCollectorCredentials(env);
  expect(changed).not.toBe(first);
  expect([...changed.keys()]).toEqual(["collector-b"]);
  // An invalid setting is refused on every request, never served from an earlier parse.
  env["SECURITY_FUSION_INGEST_SECRET"] = "short";
  expect(() => currentCollectorCredentials(env)).toThrow("shorter than 32");
  expect(() => currentCollectorCredentials(env)).toThrow("shorter than 32");
  delete env["SECURITY_FUSION_INGEST_SECRET"];
  expect(currentCollectorCredentials(env)).toBe(changed);
});
