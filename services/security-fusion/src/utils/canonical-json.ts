/**
 * Canonical JSON for event integrity hashes, deletion receipts, rule definitions and lab
 * records: object keys sorted with `localeCompare`, arrays in order, everything else as
 * `JSON.stringify` writes it. Stored digests and the receipt chain depend on this exact
 * output, so it must never change; the assurance packets keep their own variant (dates as
 * ISO strings, `undefined` as `null`), see security-fusion-assurance.ts.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}
