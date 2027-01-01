// Fetches a public URL. Blocks private, loopback and cloud-metadata addresses (SSRF),
// checks every redirect, and caps size and time.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

const blocked = new net.BlockList();
for (const [a, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) blocked.addSubnet(a, n, 'ipv4');
for (const [a, n] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16]]) blocked.addSubnet(a, n, 'ipv6');
const globalV6 = new net.BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');

export function isPublic(ip) {
  const v = net.isIP(ip);
  if (v === 4) return !blocked.check(ip, 'ipv4');
  if (v === 6) return globalV6.check(ip, 'ipv6') && !blocked.check(ip, 'ipv6');
  return false;
}

function guardedLookup(host, opts, cb) {
  dns.lookup(host, { all: true }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some((a) => !isPublic(a.address))) return cb(new Error('Blocked: that host resolves to a non-public address.'));
    return opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

function check(u) {
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http and https URLs can be fetched.');
  if (u.username || u.password) throw new Error('URLs with embedded credentials are not allowed.');
  if (u.port) throw new Error('Only the default ports (80 and 443) are allowed.');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) && !isPublic(host)) throw new Error('Blocked: non-public address.');
}

function get(u, max, signal) {
  return new Promise((resolve, reject) => {
    const req = (u.protocol === 'https:' ? https : http).get(u, {
      lookup: guardedLookup, signal, agent: false,
      headers: { 'user-agent': 'Roe-MCP/1.0 (+https://github.com/WindSecurity/roe)', accept: 'text/html,text/*,*/*;q=0.8', 'accept-encoding': 'gzip, br' }
    }, (res) => {
      const status = res.statusCode;
      if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) { res.destroy(); return resolve({ redirect: res.headers.location }); }
      if (status < 200 || status >= 300) { res.destroy(); return reject(new Error('The server answered with status ' + status + '.')); }
      const enc = res.headers['content-encoding'];
      const body = enc === 'gzip' ? res.pipe(zlib.createGunzip()) : enc === 'br' ? res.pipe(zlib.createBrotliDecompress()) : res;
      const parts = []; let size = 0;
      res.on('error', reject);
      body.on('error', reject);
      body.on('data', (d) => {
        size += d.length;
        if (size > max) { res.destroy(); return reject(new Error('That resource is larger than the ' + Math.round(max / 1048576) + ' MB limit.')); }
        parts.push(d);
      });
      body.on('end', () => resolve({ bytes: new Uint8Array(Buffer.concat(parts)), contentType: res.headers['content-type'] || '' }));
    });
    req.on('error', reject);
  });
}

export async function safeFetch(url, max = 5 * 1048576) {
  const signal = AbortSignal.timeout(15000);
  let u = new URL(url);
  for (let hop = 0; hop < 6; hop++) {
    check(u);
    const r = await get(u, max, signal);
    if (!r.redirect) return { ...r, url: u.href };
    u = new URL(r.redirect, u);
  }
  throw new Error('Too many redirects.');
}
