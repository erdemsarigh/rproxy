import net from 'node:net';
import { UserError } from './validate.js';

const NAMED = {
  loopback: ['127.0.0.0/8', '::1/128'],
  // 100.64.0.0/10: CGNAT addresses, used by Tailscale and others.
  private: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'],
  // Source: https://www.cloudflare.com/ips/
  cloudflare: [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
    '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
    '2a06:98c0::/29', '2c0f:f248::/32',
  ],
};

export function normalizeIp(ip) {
  const text = String(ip ?? '').trim().replace(/%.*$/, '');
  return text.toLowerCase().startsWith('::ffff:') && net.isIPv4(text.slice(7)) ? text.slice(7) : text;
}

/** Builds a membership check from a list of IPs, CIDRs and named networks. */
export function networkMatcher(entries) {
  const list = new net.BlockList();
  for (const cidr of entries.flatMap((entry) => NAMED[entry] ?? [entry])) {
    const [address, prefix] = cidr.split('/');
    const version = net.isIP(address);
    const bits = version === 4 ? 32 : 128;
    const length = prefix === undefined ? bits : Number(prefix);
    if (!version || !Number.isInteger(length) || length < 0 || length > bits) {
      throw new UserError(`Invalid network: "${cidr}"`);
    }
    list.addSubnet(address, length, `ipv${version}`);
  }
  return (ip) => {
    const address = normalizeIp(ip);
    const version = net.isIP(address);
    return version !== 0 && list.check(address, `ipv${version}`);
  };
}

/**
 * Finds the real client address. X-Forwarded-For is read only when the connection comes
 * from a trusted proxy, from right to left, up to the first untrusted address.
 */
export function resolveClient(remoteAddress, forwardedFor, isTrusted) {
  const remote = normalizeIp(remoteAddress);
  if (!isTrusted(remote)) return { ip: remote, chain: [remote] };
  const hops = String(forwardedFor ?? '').split(',').map(normalizeIp).filter((ip) => net.isIP(ip));
  const chain = [...hops, remote];
  const ip = chain.findLast((hop) => !isTrusted(hop)) ?? chain[0];
  return { ip, chain };
}
