import type { IncomingMessage } from 'node:http';
import { BlockList, isIP, isIPv6 } from 'node:net';

// Proxies that may tell us who the client is: this machine and private
// networks, plus anything listed in TRUSTED_PROXIES.
const trustedProxies = new BlockList();
const PRIVATE_NETWORKS = [
  '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16',
  '::1/128', 'fc00::/7', 'fe80::/10',
];
for (const network of [...PRIVATE_NETWORKS, ...(process.env.TRUSTED_PROXIES || '').split(',')]) {
  const [address, prefix] = network.trim().split('/');
  if (!address) continue;
  const family = isIPv6(address) ? 'ipv6' : 'ipv4';
  trustedProxies.addSubnet(address, parseInt(prefix ?? (family === 'ipv6' ? '128' : '32')), family);
}

/** Whether this address is this machine, a private network or a configured proxy */
export function isTrustedAddress(address: string): boolean {
  const version = isIP(address);
  return version !== 0 && trustedProxies.check(address, version === 6 ? 'ipv6' : 'ipv4');
}

function first(header: string | string[] | undefined): string | undefined {
  return Array.isArray(header) ? header[0] : header;
}

/**
 * Extract the real client IP from an HTTP request, considering Cloudflare headers
 */
export function getClientIP(req: IncomingMessage): string {
  const peer = (req.socket.remoteAddress || 'unknown').replace(/^::ffff:(?=\d+\.)/, '');
  if (!isTrustedAddress(peer)) {
    return peer;
  }

  // Cloudflare provides the real IP in CF-Connecting-IP header
  return first(req.headers['cf-connecting-ip'])
    // Fallback to X-Forwarded-For (take first IP in chain)
    || first(req.headers['x-forwarded-for'])?.split(',')[0].trim()
    // Fallback to X-Real-IP
    || first(req.headers['x-real-ip'])
    // Last resort: socket remote address
    || peer;
}
