import assert from 'node:assert/strict';
import { test } from 'node:test';
import { networkMatcher, resolveClient } from '../src/networks.js';
import { parseDomain, parseDuration, parseSubdomain, parseTarget } from '../src/validate.js';

test('hedef biçimleri', () => {
  assert.deepEqual(parseTarget('3000'), { protocol: 'http', host: null, port: 3000 });
  assert.deepEqual(parseTarget('192.168.1.20:3000'), { protocol: 'http', host: '192.168.1.20', port: 3000 });
  assert.deepEqual(parseTarget('https://nas.lan'), { protocol: 'https', host: 'nas.lan', port: 443 });
  assert.deepEqual(parseTarget('http://[fd00::1]:80/'), { protocol: 'http', host: 'fd00::1', port: 80 });
  for (const bad of ['', '0', '70000', '192.168.1.20', '999.1.1.1:80', 'ftp://a:21', 'http://a:80/yol', 'a b:80', '[zz]:80']) {
    assert.throws(() => parseTarget(bad), undefined, bad);
  }
});

test('subdomain, alan adı ve süre', () => {
  assert.equal(parseSubdomain(' Demo-1 '), 'demo-1');
  for (const bad of ['', '-a', 'a-', 'a.b', '*', 'ş', 'a'.repeat(64)]) assert.throws(() => parseSubdomain(bad), undefined, bad);
  assert.equal(parseDomain('*.Dev.Example.com.'), 'dev.example.com');
  assert.throws(() => parseDomain('localhost'));
  assert.equal(parseDuration('2h'), 7_200_000);
  assert.throws(() => parseDuration('0m'));
});

test('X-Forwarded-For yalnızca güvenilen proxy zincirinden okunur', () => {
  const none = networkMatcher([]);
  const lan = networkMatcher(['loopback', 'private']);
  assert.equal(resolveClient('::ffff:192.168.1.5', '1.2.3.4', none).ip, '192.168.1.5');
  assert.equal(resolveClient('8.8.8.8', '1.2.3.4', lan).ip, '8.8.8.8');
  assert.equal(resolveClient('127.0.0.1', '6.6.6.6, 1.2.3.4, 192.168.1.2', lan).ip, '1.2.3.4');
  assert.equal(resolveClient('127.0.0.1', undefined, lan).ip, '127.0.0.1');
  assert.throws(() => networkMatcher(['10.0.0.0/40']));
});
