/**
 * API própria usada pelo shim cliente (substitui o Firestore do Firebase).
 *
 *   POST /api/auth/login        { email, password }
 *   POST /api/auth/logout
 *   GET  /api/auth/session
 *   GET  /api/auth/accounts
 *   POST /api/fs/get            { path }
 *   POST /api/fs/query          { collection, filters }
 *   POST /api/fs/set            { path, data, merge }
 *   POST /api/fs/update         { path, data }
 *   POST /api/fs/add            { collection, data }
 *   POST /api/fs/delete         { path }
 *
 * Leitura e escrita exigem uma sessão autenticada.
 */
import {
  getDoc, setDoc, updateDoc, deleteDoc, addDoc, queryDocs, collectionGroupDocs, normalizePath,
  getAccount, upsertAccount,
  createSession, getSession, deleteSession, effectiveEmail,
} from './store.mjs';
import { config } from './config.mjs';
import { verifyPassword } from './supabase.mjs';
import { createIdToken, createRefreshToken } from './tokens.mjs';
import {
  readJson, sendJson, parseCookies, setCookie,
} from './http-util.mjs';

export function currentAccount(req) {
  const cookies = parseCookies(req);
  const session = getSession(cookies[config.cookieName]);
  if (!session) return null;
  const account = getAccount(session.uid);
  return account && config.allowedEmails.includes(String(account.email).toLowerCase()) ? account : null;
}

export function currentUid(req) {
  const acc = currentAccount(req);
  return acc ? acc.uid : null;
}

/** Conta como o app espera (com e-mail efetivo — nunca vazio). */
function sessionAccount(account) {
  if (!account) return account;
  return { ...account, email: effectiveEmail(account) };
}

function tokensFor(account) {
  const idToken = createIdToken(account);
  return {
    idToken,
    accessToken: idToken,
    refreshToken: createRefreshToken(account.uid),
    expiresIn: config.tokenTtlSeconds,
    expirationTime: Date.now() + config.tokenTtlSeconds * 1000,
  };
}

/** Mantém o perfil no formato esperado pelo frontend self-host fornecido.
 * O roteador original inicializa tier=7 e donationAmount=0 em toda entrada
 * em rota protegida. tier é uma flag da interface local, não uma autorização
 * do backend. A autenticação continua dependendo da senha e ALLOWED_EMAILS.
 */
function ensureUserDoc(account) {
  const path = `users/${account.uid}`;
  const existing = getDoc(path);
  if (!existing) {
    setDoc(path, {
      uid: account.uid,
      name: account.displayName || account.email || 'Agente',
      email: account.email || '',
      pictureURL: account.photoURL || '',
      pictureFullPath: '',
      publicProfile: false,
      tier: 7,
      donationAmount: 0,
      campaignsId: [],
      notifications: [],
      createdAt: Date.now(),
    });
  } else {
    // Corrige também os perfis já criados na primeira versão, sem alterar
    // fichas, campanhas, notificações ou as preferências do jogador.
    const changes = {};
    if (existing.data.tier !== 7) changes.tier = 7;
    if (existing.data.donationAmount === undefined) changes.donationAmount = 0;
    if (existing.data.pictureURL === undefined) changes.pictureURL = '';
    if (existing.data.pictureFullPath === undefined) changes.pictureFullPath = '';
    if (existing.data.publicProfile === undefined) changes.publicProfile = false;
    if (Object.keys(changes).length) updateDoc(path, changes);
  }
  return getDoc(path);
}

// Protege a identidade dos perfis, sem bloquear as operações colaborativas
// de campanhas. Não constitui ACL individual de fichas: o grupo é de confiança.
function checkUserWrite(uid, path, data) {
  const match = /^users\/([^/]+)$/.exec(normalizePath(path));
  if (!match) return { data, userDoc: false };
  if (!getAccount(match[1])) return null;
  const cleaned = { ...data };
  for (const key of Object.keys(cleaned)) {
    const root = key.split('.')[0];
    if (['uid', 'email', 'tier', 'createdAt'].includes(root)) {
      // O frontend pode enviar estes campos inalterados junto com o perfil.
      const existing = getDoc(path)?.data?.[root];
      if (key === root && JSON.stringify(cleaned[key]) === JSON.stringify(existing)) { delete cleaned[key]; continue; }
      return null;
    }
    if (match[1] !== uid && !['campaignsId', 'notifications'].includes(root)) return null;
  }
  return { data: cleaned, userDoc: true };
}

// Limite adicional por e-mail para reduzir tentativas automatizadas.
const attempts = new Map();
function allowAttempt(email) {
  const now = Date.now();
  if (attempts.size >= 1000) {
    for (const [key, value] of attempts) if (value.until <= now) attempts.delete(key);
    if (attempts.size >= 1000 && !attempts.has(email)) return false;
  }
  const entry = attempts.get(email);
  if (!entry || entry.until <= now) { attempts.set(email, { count: 1, until: now + 600000 }); return true; }
  return ++entry.count <= 10;
}

export async function handleApi(req, res, url) {
  const pathname = url.pathname.replace(/\/+$/, '');
  const method = req.method.toUpperCase();

  /* ------------------------------- auth ------------------------------- */
  if (pathname === '/api/auth/session' && method === 'GET') {
    const account = currentAccount(req);
    if (!account) return sendJson(res, 200, { user: null });
    const tokens = tokensFor(account);
    return sendJson(res, 200, { user: sessionAccount(account), tokens });
  }

  if (pathname === '/api/auth/accounts' && method === 'GET') {
    // Não divulgar a lista de contas e não oferecer login por UID.
    return sendJson(res, 404, { error: 'not-found' });
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    const body = await readJson(req);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254 ||
        !password || password.length > 1024 || body.uid) {
      return sendJson(res, 400, { error: 'invalid-credentials' });
    }
    if (!config.allowedEmails.includes(email)) return sendJson(res, 401, {error:'invalid-credentials'});
    if (!allowAttempt(email)) return sendJson(res, 429, { error: 'too-many-attempts' });
    const user = await verifyPassword(email, password);
    if (!user || !config.allowedEmails.includes(String(user.email).toLowerCase())) return sendJson(res, 401, { error: 'invalid-credentials' });
    attempts.delete(email);
    const old = getAccount(user.id);
    const name = old?.displayName || String(user.user_metadata?.display_name ||
      user.user_metadata?.full_name || user.email.split('@')[0]).slice(0, 60);
    const account = upsertAccount({ uid: user.id, email: user.email, displayName: name, provider: 'local' });
    // Renova a sessão ao fazer login. Senhas nunca são gravadas no estado.
    deleteSession(parseCookies(req)[config.cookieName]);
    const token = createSession(account.uid);
    setCookie(res, config.cookieName, token);
    ensureUserDoc(account);
    return sendJson(res, 200, { user: sessionAccount(account), tokens: tokensFor(account) });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    const cookies = parseCookies(req);
    deleteSession(cookies[config.cookieName]);
    setCookie(res, config.cookieName, '', { maxAge: 0 });
    return sendJson(res, 200, { ok: true });
  }

  /* ------------------------------ firestore --------------------------- */
  // Todos os documentos são reservados aos membros autenticados do grupo.
  const uid = currentUid(req);
  const needsLogin = () => {
    if (uid) return false;
    sendJson(res, 401, { error: 'unauthorized' });
    return true;
  };

  if (pathname === '/api/fs/get' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    const path = normalizePath(body.path);
    // Corrige o perfil de uma sessão ainda ativa, antes da verificação do
    // roteador da SPA. Não modifica o perfil de outro jogador.
    const doc = path === `users/${uid}`
      ? ensureUserDoc(currentAccount(req))
      : getDoc(path);
    return sendJson(res, 200, { doc });
  }

  if (pathname === '/api/fs/query' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    const filters = Array.isArray(body.filters) ? body.filters : [];
    const docs = body.group
      ? collectionGroupDocs(body.group, filters)
      : queryDocs(body.collection, filters);
    if (body.limit) docs.splice(Number(body.limit));
    return sendJson(res, 200, { docs });
  }

  if (pathname === '/api/fs/set' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    if (!body.path) return sendJson(res, 400, { error: 'missing-path' });
    const change = checkUserWrite(uid, body.path, body.data || {});
    if (!change) return sendJson(res, 403, { error: 'forbidden' });
    const doc = setDoc(body.path, change.data, { merge: change.userDoc || !!body.merge });
    return sendJson(res, 200, { doc });
  }

  if (pathname === '/api/fs/update' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    try {
      const change = checkUserWrite(uid, body.path, body.data || {});
      if (!change) return sendJson(res, 403, { error: 'forbidden' });
      const doc = updateDoc(body.path, change.data);
      return sendJson(res, 200, { doc });
    } catch (e) {
      if (e.code === 'not-found') return sendJson(res, 404, { error: 'not-found' });
      throw e;
    }
  }

  if (pathname === '/api/fs/add' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    if (normalizePath(body.collection) === 'users') return sendJson(res, 403, {error:'forbidden'});
    const doc = addDoc(body.collection, body.data || {});
    return sendJson(res, 200, { doc });
  }

  if (pathname === '/api/fs/delete' && method === 'POST') {
    if (needsLogin()) return true;
    const body = await readJson(req);
    if (/^users\/[^/]+$/.test(normalizePath(body.path))) return sendJson(res, 403, {error:'forbidden'});
    deleteDoc(body.path);
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === '/api/health') {
    return sendJson(res, 200, { ok: true, uid, time: Date.now() });
  }

  return false;
}
