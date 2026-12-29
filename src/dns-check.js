import crypto from 'node:crypto';
import dns from 'node:dns/promises';

/** Checks how the wildcard record looks from the internet by resolving a random name. */
export async function checkWildcard(domain, publicIp) {
  const resolver = new dns.Resolver({ timeout: 3_000, tries: 1 });
  resolver.setServers((process.env.RPROXY_DNS_SERVERS || '1.1.1.1,8.8.8.8').split(','));
  const name = `rproxy-${crypto.randomBytes(4).toString('hex')}.${domain}`;
  try {
    const addresses = await resolver.resolve4(name);
    return { ok: publicIp ? addresses.includes(publicIp) : true, addresses, expected: publicIp, error: null };
  } catch (err) {
    const missing = err.code === 'ENOTFOUND' || err.code === 'ENODATA';
    return { ok: false, addresses: [], expected: publicIp, error: missing ? 'missing' : 'unreachable' };
  }
}
