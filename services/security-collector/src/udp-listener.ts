import { createSocket, type Socket } from "node:dgram";
import { BlockList, isIP } from "node:net";

/**
 * The optional UDP inputs (syslog CEF and NetFlow). A datagram carries no credential, so
 * what stands between a network and a forged alert is who may send:
 *
 * - bound to loopback (the default), only loopback senders are accepted;
 * - bound to anything else, SECURITY_FUSION_UDP_SENDERS must list the addresses or CIDR
 *   ranges allowed to send, and the collector refuses to start without it.
 *
 * Datagrams from any other sender are counted and discarded before they are parsed.
 */
export interface UdpListenerConfig {
  enabled: boolean;
  bind: string;
  /** Whether a datagram from this address is read. */
  accepts(address: string): boolean;
  /** Events from datagrams that may wait in the collector queue at one time. */
  maxQueuedEvents: number;
}

function loopbackBind(bind: string): boolean {
  return bind === "localhost" || (isIP(bind) === 4 && bind.startsWith("127."));
}

function mapped(address: string): string {
  return address.replace(/^::ffff:/iu, "");
}

function parseUdpSenders(value: string): BlockList {
  const list = new BlockList();
  for (const token of value.split(/[\s,]+/u).filter(Boolean)) {
    const [base = "", prefix, extra] = token.split("/");
    const version = isIP(base);
    const family = version === 4 ? "ipv4" : version === 6 ? "ipv6" : null;
    if (family && prefix === undefined) {
      list.addAddress(base, family);
      continue;
    }
    if (family && extra === undefined && /^\d{1,3}$/u.test(prefix ?? "")) {
      const bits = Number(prefix);
      if (bits <= (family === "ipv4" ? 32 : 128)) {
        list.addSubnet(base, bits, family);
        continue;
      }
    }
    throw new Error(
      "SECURITY_FUSION_UDP_SENDERS entries must be IP addresses or CIDR ranges",
    );
  }
  return list;
}

export function readUdpListenerConfig(
  env: NodeJS.ProcessEnv,
  maxQueueEvents: number,
): UdpListenerConfig {
  const enabled = env["SECURITY_FUSION_UDP_ENABLED"] === "true";
  const bind = env["SECURITY_FUSION_BIND"] || "127.0.0.1";
  const raw = env["SECURITY_FUSION_UDP_SENDERS"]?.trim() ?? "";
  const senders = raw ? parseUdpSenders(raw) : null;
  if (enabled && !senders && !loopbackBind(bind))
    throw new Error(
      "SECURITY_FUSION_UDP_SENDERS must list the allowed senders when SECURITY_FUSION_BIND is not a loopback address",
    );
  const rawBudget = env["SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS"];
  let maxQueuedEvents = Math.max(1, Math.floor(maxQueueEvents / 4));
  if (rawBudget !== undefined && rawBudget !== "") {
    maxQueuedEvents = Number(rawBudget);
    if (
      !Number.isSafeInteger(maxQueuedEvents) ||
      maxQueuedEvents < 1 ||
      maxQueuedEvents > maxQueueEvents
    )
      throw new Error(
        `SECURITY_FUSION_UDP_QUEUE_MAX_EVENTS must be an integer between 1 and ${maxQueueEvents}`,
      );
  }
  const loopback = new BlockList();
  loopback.addSubnet("127.0.0.0", 8, "ipv4");
  loopback.addAddress("::1", "ipv6");
  const allowed = senders ?? loopback;
  return {
    enabled,
    bind,
    maxQueuedEvents,
    accepts(address) {
      const plain = mapped(address);
      const version = isIP(plain);
      if (!version) return false;
      return allowed.check(plain, version === 4 ? "ipv4" : "ipv6");
    },
  };
}

export interface UdpListener {
  socket: Socket;
  /** Datagrams discarded because their sender is not allowed. */
  refused(): number;
}

/** Bind one UDP input. `onDatagram` sees only datagrams from allowed senders. */
export function listenUdp(options: {
  port: number;
  config: Pick<UdpListenerConfig, "bind" | "accepts">;
  onDatagram: (message: Buffer, address: string) => void;
  /** Called at most once a minute with the number refused so far. */
  onRefused?: (total: number) => void;
  now?: () => number;
}): UdpListener {
  const socket = createSocket("udp4");
  const now = options.now ?? Date.now;
  let refused = 0;
  let reportedAt = -Infinity;
  socket.on("message", (message, remote) => {
    if (!options.config.accepts(remote.address)) {
      refused++;
      if (now() - reportedAt >= 60_000) {
        reportedAt = now();
        options.onRefused?.(refused);
      }
      return;
    }
    options.onDatagram(message, mapped(remote.address));
  });
  socket.bind(options.port, options.config.bind);
  return { socket, refused: () => refused };
}
