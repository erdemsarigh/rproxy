import net from 'node:net';

const TTL_MS = 4_000;

/** Hedef portlara TCP bağlantısı deneyerek uygulamanın ayakta olup olmadığını söyler. */
export class HealthChecker {
  #cache = new Map();

  check({ host, port }) {
    const key = `${host}|${port}`;
    const cached = this.#cache.get(key);
    if (cached && Date.now() - cached.at < TTL_MS) return cached.result;
    const result = connect(host, port);
    if (this.#cache.size > 1_000) this.#cache.clear();
    this.#cache.set(key, { at: Date.now(), result });
    return result;
  }
}

function connect(host, port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (ok, reason = null) => {
      socket.destroy();
      resolve({ ok, reason });
    };
    socket.setTimeout(2_000, () => done(false, 'timeout'));
    socket.once('connect', () => done(true));
    socket.once('error', (err) => done(false, err.code === 'ECONNREFUSED' ? 'refused' : 'unreachable'));
  });
}
