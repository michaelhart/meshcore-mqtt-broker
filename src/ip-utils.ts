import type { IncomingHttpHeaders, IncomingMessage } from 'node:http';
import { BlockList, isIP } from 'node:net';

/**
 * Proxies trusted to name the client when TRUSTED_PROXIES is not set: this machine,
 * and Docker's bridge networks (172.16.0.0/12), because a port that Docker publishes
 * reaches the container from the bridge's gateway (for example 172.17.0.1).
 */
export const DEFAULT_TRUSTED_PROXIES = '127.0.0.0/8,::1/128,172.16.0.0/12';

/** Whether a TCP peer may tell us who the client is, and how to read what it says */
export class ProxyTrust {
  private readonly trusted = new BlockList();

  /**
   * @param cidrs comma-separated addresses or CIDR ranges of the proxies in front of the broker
   * @param useForwardedFor also read X-Forwarded-For when CF-Connecting-IP is missing
   */
  constructor(cidrs: string, private readonly useForwardedFor = false) {
    for (const entry of cidrs.split(',').map(part => part.trim()).filter(Boolean)) {
      const [address, prefixText] = entry.split('/');
      const version = isIP(normalizeAddress(address));
      const prefix = prefixText === undefined ? (version === 6 ? 128 : 32) : Number(prefixText);
      if (version === 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > (version === 6 ? 128 : 32)) {
        throw new Error(`Invalid trusted proxy address or range: ${entry}`);
      }
      this.trusted.addSubnet(normalizeAddress(address), prefix, version === 6 ? 'ipv6' : 'ipv4');
    }
  }

  /** Whether this address is one of the trusted proxies */
  isTrusted(address: string): boolean {
    const normalized = normalizeAddress(address);
    const version = isIP(normalized);
    return version !== 0 && this.trusted.check(normalized, version === 6 ? 'ipv6' : 'ipv4');
  }

  /**
   * The client's address. Forwarding headers count only when the TCP peer is a trusted
   * proxy: CF-Connecting-IP (Cloudflare sets it and replaces any the client sent), then,
   * if enabled, the rightmost X-Forwarded-For entry that is not a trusted proxy (the entry
   * the nearest untrusted hop was seen as).
   */
  clientIP(peerAddress: string | undefined, headers: IncomingHttpHeaders): string {
    const peer = normalizeAddress(peerAddress || 'unknown');
    if (!this.isTrusted(peer)) {
      return peer;
    }

    const cloudflare = singleHeader(headers['cf-connecting-ip']);
    if (cloudflare !== undefined) {
      const address = normalizeAddress(cloudflare);
      // A value that is not one address (e.g. two headers joined) is ignored
      return isIP(address) ? address : peer;
    }

    if (this.useForwardedFor) {
      const hops = ([] as string[]).concat(headers['x-forwarded-for'] ?? [])
        .join(',').split(',').map(hop => normalizeAddress(hop.trim())).filter(Boolean);
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!isIP(hops[i])) return peer;
        if (!this.isTrusted(hops[i])) return hops[i];
      }
    }

    return peer;
  }
}

/** Write IPv4 addresses that arrive as IPv6 (::ffff:1.2.3.4) the IPv4 way */
export function normalizeAddress(address: string): string {
  return address.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
}

function singleHeader(header: string | string[] | undefined): string | undefined {
  if (Array.isArray(header)) return header.length === 1 ? header[0].trim() : header.length > 1 ? '' : undefined;
  return header?.trim();
}

const proxyTrust = new ProxyTrust(
  process.env.TRUSTED_PROXIES?.trim() || DEFAULT_TRUSTED_PROXIES,
  process.env.TRUST_X_FORWARDED_FOR === 'true',
);

/** The real client IP of an HTTP request, from a trusted proxy's headers when there is one */
export function getClientIP(req: IncomingMessage): string {
  return proxyTrust.clientIP(req.socket.remoteAddress, req.headers);
}
