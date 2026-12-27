import { config } from './config.mjs';

export async function readBody(req, limit = 12 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > limit) { reject(Object.assign(new Error('payload too large'), {status: 413})); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export async function readJson(req) {
  const buf = await readBody(req);
  if (!buf.length) return {};
  let value;
  try { value = JSON.parse(buf.toString('utf8')); }
  catch { throw Object.assign(new Error('JSON inválido'), {status: 400}); }
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (v && typeof v === 'object') {
      for (const [k, item] of Object.entries(v)) {
        if (k.split('.').some(part => ['__proto__','constructor','prototype'].includes(part))) {
          throw Object.assign(new Error('Campo inválido'), {status: 400});
        }
        if (item && typeof item === 'object') stack.push(item);
      }
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Object.assign(new Error('JSON inválido'), {status: 400});
  return value;
}

export function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

export function sendText(res, status, text, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(text);
}

export function sendBuffer(res, status, buf, type, extra = {}) {
  res.writeHead(status, {
    'Content-Type': type || 'application/octet-stream',
    'Content-Length': buf.length,
    ...extra,
  });
  res.end(buf);
}

export function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* cookie inválido */ }
  }
  return out;
}

export function setCookie(res, name, value, { maxAge = config.tokenTtlSeconds, path = '/', httpOnly = true } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, `Max-Age=${maxAge}`, 'SameSite=Lax'];
  if (httpOnly) parts.push('HttpOnly');
  if (process.env.NODE_ENV !== 'test') parts.push('Secure');
  const prev = res.getHeader('Set-Cookie');
  const list = prev ? (Array.isArray(prev) ? prev : [String(prev)]) : [];
  list.push(parts.join('; '));
  res.setHeader('Set-Cookie', list);
}

export function baseUrl(req) {
  if (config.publicUrl) return config.publicUrl;
  const host = req.headers['x-forwarded-host'] || req.headers.host || `localhost:${config.port}`;
  const proto = req.headers['x-forwarded-proto'] || 'http';
  return `${proto}://${host}`;
}

export function requestHostname(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost');
  return host.split(':')[0];
}
