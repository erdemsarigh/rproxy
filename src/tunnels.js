import crypto from 'node:crypto';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import { isPaid } from './members.js';
import { normalizeIp } from './networks.js';
import { finishSocket } from './proxy.js';
import { safeEqual } from './secrets.js';
import { Usage } from './usage.js';
import { parseSubdomain } from './validate.js';

/*
 * Tünel protokolü (istemcisi client/src/tunnel.js):
 *
 *  1. İstemci https://tunnel.<alan> adresine "Upgrade: rproxy-tunnel" ile bağlanır. İsteğin ayarları
 *     x-rproxy-tunnel başlığında base64url JSON'dur, üye anahtarı "Authorization: Bearer" ile gelir.
 *  2. Sunucu 101 ve yine x-rproxy-tunnel başlığında { url, subdomain, resume, plan } döner; reddederse JSON { code, error }.
 *  3. Aynı soket üzerinde HTTP/2 başlar ama roller terstir: bağlantı açan taraf sunucudur. Her ziyaretçi
 *     bağlantısı bir CONNECT akışıdır; istemci onu yerel porta bağlar.
 *  4. Sunucu tüneli bilerek kapatırken önce "POST /closed" ile nedenini (x-rproxy-reason) bildirir; istemci o
 *     zaman yeniden bağlanmaz.
 *
 * Ücretsiz planda istemciye bir adres atanır (üyenin kimliğinden, üyeliksizde "device" değerinden türetilir) ve aylık
 * kullanımı ölçülür; 101 yanıtındaki "plan" bunu bildirir.
 *
 * Hedefi yalnızca istemci bilir. Sunucu istemciden başka bir adrese bağlanmasını isteyemez.
 */
export const PROTOCOL = 'rproxy-tunnel';
const VERSION = 1;
const HEADER = 'x-rproxy-tunnel';

const PING_EVERY_MS = 20_000;
const CHECK_EVERY_MS = 5_000;
const SAVE_USAGE_EVERY_MS = 60_000;
const PING_TIMEOUT_MS = 15_000;
const CONNECT_TIMEOUT_MS = 10_000;
const MAX_STREAMS = 200;
const WINDOW = 1024 * 1024;

const NAME_LETTERS = 'abcdefghjkmnpqrstuvwxyz';
const NAME_CHARS = `${NAME_LETTERS}23456789`;

// Hizmetin kendisine ait sanılabilecek veya ileride gerekebilecek adlar.
const RESERVED = new Set(`www api app admin tunnel mail smtp imap pop ftp ns1 ns2 mx dns status blog docs doc help support
  login signin signup auth account accounts dashboard console panel billing pay payment payments checkout cdn static assets
  autodiscover autoconfig wpad localhost rproxy security abuse postmaster webmaster hostmaster root test`.split(/\s+/));

const REASONS = {
  bad_request: [400, 'İstek anlaşılamadı.'],
  bad_version: [426, 'İstemci sürümü desteklenmiyor. Güncelleyin: npx rproxy-app@latest'],
  bad_key: [401, 'Üyelik anahtarı geçersiz.'],
  blocked: [403, 'Bu adresten yayın açılamaz.'],
  paid_only: [402, 'Ad seçmek yalnızca paralı üyelere açık. Ad vermezseniz size atanan adreste yayınlanır.'],
  bad_name: [400, 'Ad yalnızca a-z, 0-9 ve tire içerebilir, en fazla 63 karakter olabilir.'],
  name_reserved: [409, 'Bu ad kullanılamaz.'],
  name_taken: [409, 'Bu ad kullanılıyor.'],
  name_in_use: [409, 'Bu ad ile zaten açık bir yayınınız var.'],
  too_many_names: [409, 'Ayırabileceğiniz ad sayısı doldu.'],
  too_many_tunnels: [429, 'Aynı anda açık yayın sınırına ulaştınız.'],
  quota_exceeded: [403, 'Ücretsiz planın aylık kullanım sınırı doldu. Sınır ayın 1\'inde yenilenir.'],
  server_full: [503, 'Sunucu şu an dolu. Biraz sonra tekrar deneyin.'],
};

class Rejected extends Error {
  constructor(code) {
    super(REASONS[code][1]);
    this.code = code;
    this.status = REASONS[code][0];
  }
}

/** İstemcilerin açtığı tüneller. Proxy her tüneli sıradan bir yayın gibi görür. */
export class Tunnels {
  constructor({ config, store, members }) {
    this.domain = config.domain;
    this.settings = config.tunnel;
    this.host = `${config.tunnel.host}.${config.domain}`;
    this.store = store;
    this.members = members;
    this.usage = new Usage(config.dataDir, config.tunnel);
    /** subdomain -> tünel */
    this.active = new Map();
    this.timers = [
      setInterval(() => this.#ping(), PING_EVERY_MS),
      setInterval(() => this.recheck(), CHECK_EVERY_MS),
      setInterval(() => this.#saveUsage(), SAVE_USAGE_EVERY_MS),
    ];
    for (const timer of this.timers) timer.unref();
  }

  isEndpoint(authority) {
    return String(authority ?? '').toLowerCase().replace(/:\d+$/, '') === this.host;
  }

  route(subdomain) {
    return this.active.get(subdomain)?.route ?? null;
  }

  close() {
    for (const timer of this.timers) clearInterval(timer);
    for (const tunnel of [...this.active.values()]) {
      tunnel.measure();
      tunnel.kill();
    }
    this.#saveUsage();
  }

  #saveUsage() {
    try {
      this.usage.save();
    } catch (err) {
      console.error(`[tünel] kullanım kaydedilemedi: ${err.message}`);
    }
  }

  /** Yayına gelen isteği sayar; ücretsiz sınır dolmuşsa saymaz ve false döner. */
  takeRequest(route) {
    this.active.get(route.subdomain)?.measure();
    if (route.meter.exceeded) return false;
    route.meter.add('requests', 1);
    return true;
  }

  /** Yöneticinin kapatması. İstemci "ended" bilgisini alınca yeniden bağlanmaz; ısrar eden için IP engeli var. */
  end(subdomain, reason = 'closed') {
    const tunnel = this.active.get(subdomain);
    if (!tunnel) return null;
    this.active.delete(subdomain);
    const notice = tunnel.session.request({ ':method': 'POST', ':path': '/closed', 'x-rproxy-reason': reason }, { endStream: true });
    notice.on('error', () => {}).on('close', tunnel.kill).resume();
    setTimeout(tunnel.kill, 1_000).unref();
    this.onClose?.(tunnel.route);
    return tunnel;
  }

  /** Üyesi silinen, hakkı biten, anahtarı değişen veya aylık sınırı dolan tünelleri kapatır. */
  recheck() {
    this.usage.roll();
    for (const { route, memberId, keyHash, named, measure } of [...this.active.values()]) {
      measure();
      if (memberId) {
        const member = this.members.byId(memberId);
        if (!member || member.keyHash !== keyHash) {
          this.end(route.subdomain, 'bad_key');
          continue;
        }
        if (named && !isPaid(member)) {
          this.end(route.subdomain, 'paid_only');
          continue;
        }
        route.meter.free = !isPaid(member);
      }
      if (route.meter.exceeded) this.end(route.subdomain, 'quota_exceeded');
    }
  }

  #ping() {
    for (const tunnel of this.active.values()) {
      const timeout = setTimeout(() => tunnel.kill(), PING_TIMEOUT_MS);
      const sent = !tunnel.session.destroyed && tunnel.session.ping(() => clearTimeout(timeout));
      if (!sent) clearTimeout(timeout);
    }
  }

  /** tunnel.<alan> adresine gelen düz istekler. */
  handleRequest(req, res) {
    const send = (status, body) => {
      const text = JSON.stringify(body);
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(text) }).end(text);
    };
    try {
      if (req.method === 'GET' && req.url === '/account') {
        const member = this.#member(req);
        if (!member) throw new Rejected('bad_key');
        const plan = this.usage.meter([`member:${member.id}`], !isPaid(member)).describe();
        return send(200, { email: member.email, paid: isPaid(member), paidUntil: member.paidUntil, names: this.members.namesOf(member), plan });
      }
      send(404, { error: 'Bu adres rproxy-app istemcisi içindir.' });
    } catch (err) {
      if (!(err instanceof Rejected)) throw err;
      send(err.status, { code: err.code, error: err.message });
    }
  }

  #member(req) {
    const key = /^Bearer (.+)$/i.exec(req.headers.authorization ?? '')?.[1];
    if (!key) return null;
    const member = this.members.byKey(key);
    if (!member) throw new Rejected('bad_key');
    return member;
  }

  handleUpgrade(req, socket, head, client) {
    try {
      this.#open(req, socket, head, normalizeIp(client.ip));
    } catch (err) {
      if (!(err instanceof Rejected)) {
        socket.destroy();
        throw err;
      }
      const body = JSON.stringify({ code: err.code, error: err.message });
      finishSocket(socket, `HTTP/1.1 ${err.status} ${http.STATUS_CODES[err.status]}\r\ncontent-type: application/json; charset=utf-8\r\n`
        + `content-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`);
    }
  }

  #open(req, socket, head, ip) {
    if (String(req.headers.upgrade).toLowerCase() !== PROTOCOL) throw new Rejected('bad_request');
    const options = readOptions(req.headers[HEADER]);
    // İstemci 101'i görmeden veri yollamaz.
    if (head.length) throw new Rejected('bad_request');
    if (options.version !== VERSION) throw new Rejected('bad_version');
    if (this.members.isBlocked(ip)) throw new Rejected('blocked');
    const member = this.#member(req);
    const auth = readAuth(options.auth);
    const port = Number.isInteger(options.port) && options.port > 0 && options.port < 65536 ? options.port : null;
    if (!port) throw new Rejected('bad_request');

    if (options.device !== undefined && !TOKEN.test(options.device)) throw new Rejected('bad_request');

    // Sınırların uygulandığı kimlikler; ilki adresi de belirler. Dosyaya yazıldıkları için cihaz ve IP'nin yalnızca özeti tutulur.
    const owners = member
      ? [`member:${member.id}`]
      : [`device:${this.#hmac(`device|${options.device ?? options.nonce}`)}`, `ip:${this.#hmac(`ip|${networkOf(ip)}`)}`];
    const free = !isPaid(member);
    const meter = this.usage.meter(owners, free);
    if (meter.exceeded) throw new Rejected('quota_exceeded');

    const resumed = this.#canResume(options);
    const named = options.name !== undefined && options.name !== null;
    const subdomain = named ? this.#claim(options.name, member, resumed) : resumed ? options.resume.subdomain : this.#assigned(owners[0]);

    // Kopan bağlantı sunucuda henüz fark edilmemiş olabilir; aynı istemcinin eskisinin yerine geç.
    const previous = resumed ? this.active.get(subdomain) : null;
    if (!previous) {
      if (this.active.size >= this.settings.maxTotal) throw new Rejected('server_full');
      const same = [...this.active.values()].filter((t) => t.owners.some((owner) => owners.includes(owner)));
      if (same.length >= (free ? this.settings.freeTunnels : this.settings.maxPerMember)) throw new Rejected('too_many_tunnels');
    }
    previous?.kill();

    const info = { url: `https://${subdomain}.${this.domain}`, subdomain, resume: this.#resumeToken(subdomain, options.nonce), plan: meter.describe() };
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: ${PROTOCOL}\r\n${HEADER}: ${encode(info)}\r\n\r\n`);
    socket.setTimeout(0);
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30_000);

    const session = http2.connect(`http://${this.host}`, {
      createConnection: () => socket,
      settings: { enablePush: false, initialWindowSize: WINDOW },
      maxSessionMemory: 64,
    });
    session.setLocalWindowSize?.(8 * WINDOW);
    const route = {
      id: this.#routeId(subdomain, options.nonce),
      subdomain,
      protocol: 'http',
      host: 'localhost',
      port,
      hostHeader: options.hostHeader === 'target' ? 'target' : 'preserve',
      auth,
      enabled: true,
      expiresAt: null,
      agent: new TunnelAgent(session),
      meter,
    };
    // Tünelin soketinden iki yönde geçen her bayt sayılır.
    let measured = socket.bytesRead + socket.bytesWritten;
    const measure = () => {
      const total = socket.bytesRead + socket.bytesWritten;
      meter.add('bytes', total - measured);
      measured = total;
    };
    // session.destroy() tek başına karşı tarafın kapatmasını bekler; açık WebSocket varken bu hiç olmayabilir.
    // Bir tur beklenir: Node, soketteki birikmiş veriyi işlemeden kapatılan oturumda çöküyor.
    const kill = () => setImmediate(() => {
      session.destroy();
      socket.destroy();
    });
    const tunnel = { route, session, kill, measure, owners, ip, memberId: member?.id ?? null, keyHash: member?.keyHash, named, openedAt: new Date().toISOString() };
    this.active.set(subdomain, tunnel);
    session.on('error', () => {});
    session.on('goaway', kill);
    socket.on('close', () => session.destroy()).on('end', kill);
    // İstemci bize akış açamaz.
    session.on('stream', (stream) => stream.close());
    session.on('close', () => {
      measure();
      socket.destroy();
      route.agent.destroy();
      if (this.active.get(subdomain) === tunnel) {
        this.active.delete(subdomain);
        this.onClose?.(route);
      }
    });
    console.log(`[tünel] açıldı: ${subdomain} (${member?.email ?? 'üyeliksiz'}, ${ip})`);
  }

  #claim(value, member, resumed) {
    if (!isPaid(member)) throw new Rejected('paid_only');
    let name;
    try {
      name = parseSubdomain(value);
    } catch {
      throw new Rejected('bad_name');
    }
    if (RESERVED.has(name) || name === this.settings.host || name.startsWith('xn--')) throw new Rejected('name_reserved');
    if (this.store.bySubdomain.has(name)) throw new Rejected('name_taken');
    const current = this.active.get(name);
    if (current && current.memberId !== member.id) throw new Rejected('name_taken');
    if (current && !resumed) throw new Rejected('name_in_use');
    const refused = this.members.claim(name, member, this.settings.maxNames);
    if (refused) throw new Rejected(refused);
    return name;
  }

  /** Sahibine ait, tahmin edilemeyen ama hep aynı kalan adreslerden boştaki ilki. Hiçbir yerde kayıtlı değildir. */
  #assigned(owner) {
    for (let slot = 0; ; slot++) {
      const digest = Buffer.from(this.#hmac(`name|${owner}|${slot}`), 'base64url').subarray(0, 10);
      const name = Array.from(digest, (byte, at) => (at ? NAME_CHARS[byte % NAME_CHARS.length] : NAME_LETTERS[byte % NAME_LETTERS.length])).join('');
      if (!this.active.has(name) && !this.store.bySubdomain.has(name) && !this.members.ownerOf(name)) return name;
    }
  }

  #hmac(text) {
    return crypto.createHmac('sha256', this.store.state.cookieSecret).update(text).digest('base64url');
  }

  /** Yeniden bağlanınca ziyaretçinin parola çerezi geçerli kalsın diye kimlik sabit. */
  #routeId(subdomain, nonce) {
    return `tunnel:${this.#hmac(`route|${subdomain}|${nonce}`)}`;
  }

  #resumeToken(subdomain, nonce) {
    return this.#hmac(`resume|${subdomain}|${nonce}`);
  }

  /** Adresi daha önce bu istemciye verdiğimizi, sunucuda kayıt tutmadan doğrular. */
  #canResume({ resume, nonce, name }) {
    if (typeof resume?.subdomain !== 'string' || typeof resume.token !== 'string') return false;
    if (!safeEqual(resume.token, this.#resumeToken(resume.subdomain, nonce))) return false;
    // Bağlantı koptuğu sırada aynı kullanıcının başka bir süreci adresi almış olabilir.
    const current = this.active.get(resume.subdomain);
    if (current && current.route.id !== this.#routeId(resume.subdomain, nonce)) return false;
    if (name !== undefined && name !== null) return String(name).trim().toLowerCase() === resume.subdomain;
    // Atanan adres; bu arada bir yayına veya üyeye verilmişse yenisi seçilir.
    return !this.store.bySubdomain.has(resume.subdomain) && !this.members.ownerOf(resume.subdomain);
  }
}

/**
 * Her ziyaretçi bağlantısı için tünelde bir akış açar. Bağlantılar yeniden kullanılmaz: akış açmak ek tur
 * gerektirmez, yerel bağlantı ucuzdur ve kapanmak üzere olan bağlantıya istek yazma yarışı oluşmaz.
 */
class TunnelAgent extends http.Agent {
  constructor(session) {
    super({ keepAlive: false, maxSockets: MAX_STREAMS });
    this.session = session;
  }

  createConnection(_options, callback) {
    const { session } = this;
    if (session.closed || session.destroyed) {
      process.nextTick(callback, Object.assign(new Error('tünel kapandı'), { code: 'RPROXY_TUNNEL_CLOSED' }));
      return undefined;
    }
    const stream = session.request({ ':method': 'CONNECT', ':authority': 'local' }, { endStream: false });
    const timer = setTimeout(() => {
      stream.destroy(Object.assign(new Error('tünel zaman aşımı'), { code: 'RPROXY_TIMEOUT' }));
    }, CONNECT_TIMEOUT_MS);
    stream.on('close', () => clearTimeout(timer));
    // Yanıtı beklemeden yazarız; yerel uygulama kapalıysa istemci 502 döner.
    stream.on('response', (headers) => {
      clearTimeout(timer);
      if (headers[':status'] !== 200) {
        stream.destroy(Object.assign(new Error('yerel uygulama yanıt vermiyor'), { code: 'ECONNREFUSED' }));
      }
    });
    // Node'un HTTP istemcisi ve proxy, net.Socket yöntemlerini bekler.
    for (const method of ['setNoDelay', 'setKeepAlive', 'ref', 'unref']) stream[method] = () => stream;
    return stream;
  }
}

const TOKEN = /^[\w-]{16,64}$/;

/** IPv6'da kullanıcıya en az bir /64 verilir; içindeki adresler tek kullanıcı sayılır. */
function networkOf(ip) {
  if (!net.isIPv6(ip)) return ip;
  const [head, tail] = ip.split('::');
  const parts = head ? head.split(':') : [];
  if (tail !== undefined) {
    const rest = tail ? tail.split(':').length + (tail.includes('.') ? 1 : 0) : 0;
    while (parts.length < 8 - rest) parts.push('0');
    if (tail) parts.push(...tail.split(':'));
  }
  return parts.slice(0, 4).map((part) => parseInt(part, 16).toString(16)).join(':');
}

function readOptions(header) {
  try {
    const value = JSON.parse(Buffer.from(String(header ?? ''), 'base64url').toString());
    if (value && typeof value === 'object' && TOKEN.test(value.nonce)) return value;
  } catch {
    // aşağıdaki ret her iki durumu da anlatıyor
  }
  throw new Rejected('bad_request');
}

/** Parola özeti istemcide hesaplanır; sunucuya düz metin gelmez. */
function readAuth(auth) {
  if (auth === undefined || auth === null) return null;
  const valid = typeof auth.username === 'string' && auth.username.length > 0 && auth.username.length <= 100 && !auth.username.includes(':')
    && /^scrypt\$[\w-]{22}\$[\w-]{43}$/.test(auth.passwordHash);
  if (!valid) throw new Rejected('bad_request');
  return { username: auth.username, passwordHash: auth.passwordHash };
}

const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
