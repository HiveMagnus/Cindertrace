// Local sign-in admission. The standalone console this was ported from is retired, so
// nothing else reads these Redis keys; the key names are kept from that port.
//
// Policy: only failed sign-ins are counted. A sign-in is refused when the same client
// address has too many failures for that account, or too many failures overall. Failures
// from other addresses only add a short, bounded delay to the account's sign-ins: they
// never cause a correct password to be refused. Nothing global is held while waiting.
import { createHmac } from "node:crypto";
import { Redis } from "ioredis";

const WINDOW_MS = 15 * 60 * 1000;
const SOURCE_LIMIT = 20;
const PAIR_LIMIT = 5;
const MAX_CONCURRENT_AUTH = 8;
const MAX_CONCURRENT_PER_SOURCE = 2;
const MAX_DELAY_MS = 4_000;
/** Failures for one account, from any address, before its sign-ins are slowed. */
const ACCOUNT_DELAY_AFTER = 5;
const MAX_ACCOUNT_DELAY_MS = 2_000;
const SLOT_LEASE_MS = 30_000;
/** A refused client is reported once per interval, not once per request. */
const REFUSAL_NOTE_INTERVAL_MS = 60_000;

// RELAX_AUTH_LIMITS is a runtime-only testing mode: the same keys and admission
// flow run with a very high ceiling and no retry delay.
const RELAXED_ATTEMPT_LIMIT = 10_000;
const RELAXED_CONCURRENT_AUTH = 256;
function admissionLimits() {
  return process.env["RELAX_AUTH_LIMITS"] === "true"
    ? {
        source: RELAXED_ATTEMPT_LIMIT,
        pair: RELAXED_ATTEMPT_LIMIT,
        concurrent: RELAXED_CONCURRENT_AUTH,
        concurrentPerSource: RELAXED_CONCURRENT_AUTH,
        maxDelayMs: 0,
        maxAccountDelayMs: 0,
      }
    : {
        source: SOURCE_LIMIT,
        pair: PAIR_LIMIT,
        concurrent: MAX_CONCURRENT_AUTH,
        concurrentPerSource: MAX_CONCURRENT_PER_SOURCE,
        maxDelayMs: MAX_DELAY_MS,
        maxAccountDelayMs: MAX_ACCOUNT_DELAY_MS,
      };
}

/** Failure counts for source, account and pair; reads only. */
export const READ_SCRIPT = `
local counts = {}
for i, key in ipairs(KEYS) do
  counts[i] = tonumber(redis.call('GET', key) or '0')
end
return counts
`;

/** One failed sign-in: source, account and pair each count it for one window. */
export const FAILURE_SCRIPT = `
local counts = {}
for i, key in ipairs(KEYS) do
  counts[i] = redis.call('INCR', key)
  if counts[i] == 1 then redis.call('PEXPIRE', key, ARGV[1]) end
end
return counts
`;

/** A password-check slot: one of the global slots and one of this source's. */
export const ACQUIRE_SCRIPT = `
local total = tonumber(redis.call('GET', KEYS[1]) or '0')
local mine = tonumber(redis.call('GET', KEYS[2]) or '0')
if total >= tonumber(ARGV[1]) or mine >= tonumber(ARGV[2]) then return 0 end
redis.call('INCR', KEYS[1])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
redis.call('INCR', KEYS[2])
redis.call('PEXPIRE', KEYS[2], ARGV[3])
return 1
`;

export const RELEASE_SCRIPT = `
for _, key in ipairs(KEYS) do
  local count = tonumber(redis.call('GET', key) or '0')
  if count <= 1 then redis.call('DEL', key) else redis.call('DECR', key) end
end
return 0
`;

/** 1 for the first refusal of a source in an interval, 0 for the ones that follow. */
export const NOTE_REFUSAL_SCRIPT = `
if redis.call('SET', KEYS[1], '1', 'PX', ARGV[1], 'NX') then return 1 end
return 0
`;

export interface AuthRateLimitStore {
  eval(
    script: string,
    numberOfKeys: number,
    ...args: Array<string | number>
  ): Promise<unknown>;
  del(...keys: string[]): Promise<unknown>;
}

export interface AuthPermit {
  allowed: boolean;
  retryAfterSeconds: number;
  /**
   * Whether a refusal should be written to the audit records: true for the first
   * refusal of a client address in an interval, false for the repeats that follow.
   */
  reportRefusal: boolean;
  sourceLabel: string;
  usernameLabel: string;
  pairLabel: string;
  release(): Promise<void>;
  /** Count a wrong password or authenticator code against this source and account. */
  recordFailure(): Promise<void>;
  clearSuccessfulPair(): Promise<void>;
}

function label(kind: string, value: string): string {
  const key =
    process.env["AUTH_RATE_LIMIT_LABEL_KEY"] ??
    process.env["SESSION_SECRET"] ??
    "";
  if (key.length < 32)
    throw new Error("Dedicated authentication identity secret is required");
  return createHmac("sha256", key)
    .update(`${kind}\0${value}`)
    .digest("hex")
    .slice(0, 24);
}

function counts(raw: unknown, length: number): number[] {
  const values = Array.isArray(raw) ? raw.map(Number) : [];
  if (values.length !== length || values.some((count) => !Number.isFinite(count)))
    throw new Error("invalid Redis limiter response");
  return values;
}

export function createAuthProtection(
  store: AuthRateLimitStore,
  sleep: (milliseconds: number) => Promise<void> = (milliseconds) =>
    new Promise((resolve) => setTimeout(resolve, milliseconds)),
) {
  return async function beginAuthentication(
    source: string,
    username: string,
  ): Promise<AuthPermit> {
    const prefix = process.env["REDIS_PREFIX"] ?? "cindertrace-";
    const sourceLabel = label("source", source);
    const usernameLabel = label("username", username.trim().toLowerCase());
    const pairLabel = label(
      "pair",
      `${source}\0${username.trim().toLowerCase()}`,
    );
    const concurrencyKey = `${prefix}dashboard-auth:concurrency`;
    const sourceConcurrencyKey = `${prefix}dashboard-auth:concurrency:${sourceLabel}`;
    const sourceKey = `${prefix}dashboard-auth:source:${sourceLabel}`;
    const usernameKey = `${prefix}dashboard-auth:username:${usernameLabel}`;
    const pairKey = `${prefix}dashboard-auth:pair:${pairLabel}`;
    const refusalNoteKey = `${prefix}dashboard-auth:refusal-noted:${sourceLabel}`;
    const limits = admissionLimits();
    let acquired = false;

    try {
      const [sourceFailures, accountFailures, pairFailures] = counts(
        await store.eval(READ_SCRIPT, 3, sourceKey, usernameKey, pairKey),
        3,
      ) as [number, number, number];
      if (sourceFailures >= limits.source || pairFailures >= limits.pair)
        return await refusal(Math.ceil(WINDOW_MS / 1000));
      // Wait before taking a slot, so a waiting client holds nothing others need.
      const ownDelayMs =
        pairFailures < 1
          ? 0
          : Math.min(limits.maxDelayMs, 250 * 2 ** (pairFailures - 1));
      // Failures for this account from other addresses slow it down, and no more.
      const accountDelayMs =
        accountFailures < ACCOUNT_DELAY_AFTER
          ? 0
          : Math.min(
              limits.maxAccountDelayMs,
              250 * 2 ** Math.min(10, accountFailures - ACCOUNT_DELAY_AFTER),
            );
      const delayMs = Math.max(ownDelayMs, accountDelayMs);
      if (delayMs > 0) await sleep(delayMs);
      const slot = Number(
        await store.eval(
          ACQUIRE_SCRIPT,
          2,
          concurrencyKey,
          sourceConcurrencyKey,
          limits.concurrent,
          limits.concurrentPerSource,
          SLOT_LEASE_MS,
        ),
      );
      if (slot <= 0) return await refusal(1);
      acquired = true;
      return permit(true, 0, false);
    } catch (error) {
      console.error("[dashboard-auth] durable admission control unavailable");
      throw error;
    }

    async function refusal(retryAfterSeconds: number): Promise<AuthPermit> {
      const first = Number(
        await store.eval(
          NOTE_REFUSAL_SCRIPT,
          1,
          refusalNoteKey,
          REFUSAL_NOTE_INTERVAL_MS,
        ),
      );
      return permit(false, retryAfterSeconds, first === 1);
    }

    function permit(
      allowed: boolean,
      retryAfterSeconds: number,
      reportRefusal: boolean,
    ): AuthPermit {
      let released = !acquired;
      return {
        allowed,
        retryAfterSeconds,
        reportRefusal,
        sourceLabel,
        usernameLabel,
        pairLabel,
        async release() {
          if (released) return;
          released = true;
          await store.eval(
            RELEASE_SCRIPT,
            2,
            concurrencyKey,
            sourceConcurrencyKey,
          );
        },
        async recordFailure() {
          await store.eval(
            FAILURE_SCRIPT,
            3,
            sourceKey,
            usernameKey,
            pairKey,
            WINDOW_MS,
          );
        },
        async clearSuccessfulPair() {
          // Only this address's count for this account is forgotten. The address's
          // other failures and the account's failures elsewhere run out on their own,
          // so signing in to one account does not buy more guesses at another.
          await store.del(pairKey);
        },
      };
    }
  };
}

let redis: Redis | undefined;
function authRedis(): Redis {
  if (!redis) {
    if (!process.env["REDIS_URL"])
      throw Error("Authentication storage is not configured");
    redis = new Redis(process.env["REDIS_URL"], {
      lazyConnect: true,
      maxRetriesPerRequest: 1,
      connectTimeout: 2_000,
      commandTimeout: 2_000,
      enableOfflineQueue: false,
    });
    redis.on("error", () => undefined);
  }
  return redis;
}

export const beginAuthentication = async (
  source: string,
  username: string,
): Promise<AuthPermit> => {
  const client = authRedis();
  if (client.status === "wait") await client.connect();
  return createAuthProtection(client)(source, username);
};
