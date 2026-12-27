import crypto from 'node:crypto';
import { config, cloud, b64url } from './config.mjs';
import { effectiveEmail } from './store.mjs';

function sign(input) {
  return crypto.createHmac('sha256', cloud.jwtSecret).update(input).digest('base64url');
}
function pack(payload) {
  const head = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'cris-selfhost' }));
  const body = b64url(JSON.stringify(payload));
  return head + '.' + body + '.' + sign(head + '.' + body);
}
function unpack(token, type) {
  if (typeof token !== 'string' || token.length > 8192) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const expected = sign(parts[0] + '.' + parts[1]);
    if (expected.length !== parts[2].length ||
        !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts[2]))) return null;
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (payload.kind !== type || !payload.sub || !Number.isFinite(payload.exp) ||
        payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
export function createIdToken(account, { expiresIn = config.tokenTtlSeconds } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return pack({
    kind: 'id', iss: 'https://securetoken.google.com/' + config.projectId,
    aud: config.projectId, auth_time: now, user_id: account.uid, sub: account.uid,
    iat: now, exp: now + expiresIn, email: effectiveEmail(account), email_verified: true,
    name: account.displayName || undefined, picture: account.photoURL || undefined,
    firebase: { identities: { email: [effectiveEmail(account)] }, sign_in_provider: 'password' }
  });
}
export function decodeIdToken(token) { return unpack(token, 'id'); }
export function createRefreshToken(uid) {
  return pack({ kind: 'refresh', sub: uid, exp: Math.floor(Date.now()/1000) + config.tokenTtlSeconds,
    nonce: crypto.randomBytes(12).toString('hex') });
}
export function decodeRefreshToken(token) { return unpack(token, 'refresh'); }
