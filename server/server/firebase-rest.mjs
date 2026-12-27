// Compatibilidade com o Firebase SDK do frontend local.
// Nenhum token externo ou UID informado pelo cliente cria uma sessão.
import { currentAccount } from './api.mjs';
import { effectiveEmail } from './store.mjs';
import { config } from './config.mjs';
import { createIdToken, createRefreshToken, decodeIdToken, decodeRefreshToken } from './tokens.mjs';
import { readBody, readJson, sendJson, requestHostname } from './http-util.mjs';

function identityError(res, status, message) {
  return sendJson(res, status, { error: { code: status, message } });
}
function toUserRecord(a) {
  const email = effectiveEmail(a);
  return {
    localId: a.uid, email, emailVerified: true,
    displayName: a.displayName || undefined, photoUrl: a.photoURL || undefined,
    createdAt: String(a.createdAt || Date.now()), lastLoginAt: String(a.lastLoginAt || Date.now()),
    providerUserInfo: [{ providerId: 'password', federatedId: email, email,
      displayName: a.displayName || undefined, rawId: a.uid }],
    customAttributes: '{}',
  };
}
export async function handleFirebaseRest(req, res, url) {
  const p = url.pathname, method = req.method.toUpperCase();
  if (p === '/__fb/identity/v1/projects' && method === 'GET') {
    const host = requestHostname(req);
    return sendJson(res, 200, { projectId: config.projectId, authorizedDomains: [host], authDomain: host, signInOptions: [] });
  }
  const account = currentAccount(req);
  if (!account) return identityError(res, 401, 'INVALID_ID_TOKEN');
  if (p === '/__fb/identity/v1/accounts:lookup' && method === 'POST') {
    const body = await readJson(req);
    const payload = decodeIdToken(body.idToken);
    if (!payload || payload.sub !== account.uid) return identityError(res, 400, 'INVALID_ID_TOKEN');
    return sendJson(res, 200, { users: [toUserRecord(account)] });
  }
  if (p === '/__fb/securetoken/v1/token' && method === 'POST') {
    const params = new URLSearchParams((await readBody(req)).toString('utf8'));
    const payload = decodeRefreshToken(params.get('refresh_token'));
    if (!payload || payload.sub !== account.uid) return identityError(res, 400, 'INVALID_REFRESH_TOKEN');
    const idToken = createIdToken(account);
    return sendJson(res, 200, { access_token: idToken, id_token: idToken,
      expires_in: String(config.tokenTtlSeconds), token_type: 'Bearer',
      refresh_token: createRefreshToken(account.uid), user_id: account.uid, project_id: config.projectId });
  }
  // Fluxos legados que aceitavam tokens não verificados e exclusão de contas
  // ficam indisponíveis. Contas são administradas pelo painel Supabase.
  return identityError(res, 403, 'OPERATION_NOT_ALLOWED');
}
