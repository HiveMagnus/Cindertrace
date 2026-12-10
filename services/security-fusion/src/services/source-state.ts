/**
 * `security_fusion_source_state` holds one row per source, plus, under a key
 * `<installationId>:<source>`, the checkpoint of a suite audit product pulled from one
 * installation (a suite v4 Agent server). Those rows carry a checkpoint only: source listings,
 * metrics and evidence leave them out with this filter. No source name contains `:`, so
 * without installation sources the filter changes nothing.
 */
export const SOURCE_ROWS = { NOT: { source: { contains: ":" } } } as const;
