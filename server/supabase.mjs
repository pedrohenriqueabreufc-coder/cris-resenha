// API acessada exclusivamente pelo backend. Nunca enviar a chave secret ao navegador.
import { cloud } from './config.mjs';

export async function supabaseRequest(path, { userAuth = false, ...options } = {}) {
  const headers = new Headers(options.headers || {});
  headers.set('apikey', userAuth ? cloud.publishableKey : cloud.secretKey);
  const res = await fetch(cloud.url + path, {
    ...options, headers, redirect: 'error', signal: AbortSignal.timeout(20000),
  });
  return res;
}
function errorFor(res, operation) {
  // Não registrar resposta bruta, pois ela pode conter chaves/dados privados.
  return new Error(operation + ' falhou (HTTP ' + res.status + ')');
}

export async function verifyPassword(email, password) {
  const res = await supabaseRequest('/auth/v1/token?grant_type=password', {
    userAuth: true, method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (res.status === 400 || res.status === 401 || res.status === 403) return null;
  if (res.status === 429) { const err = new Error('Muitas tentativas'); err.status = 429; throw err; }
  if (!res.ok) throw errorFor(res, 'Autenticação');
  const { user } = await res.json();
  if (!user?.id || !user.email || !user.email_confirmed_at) return null;
  return user;
}

export async function readState() {
  const res = await supabaseRequest('/rest/v1/cris_state?id=eq.1&select=state,revision');
  if (!res.ok) throw errorFor(res, 'Leitura do banco');
  const rows = await res.json();
  if (!Array.isArray(rows) || rows.length !== 1 || !rows[0].state ||
      !Number.isSafeInteger(rows[0].revision)) throw new Error('Tabela cris_state não inicializada corretamente.');
  return rows[0];
}

export async function writeState(state, revision) {
  // Só grava se a revisão no banco ainda for a que carregamos.
  const res = await supabaseRequest('/rest/v1/cris_state?id=eq.1&revision=eq.' + revision + '&select=revision', {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Prefer: 'return=representation' },
    body: JSON.stringify({ state, revision: revision + 1, updated_at: new Date().toISOString() }),
  });
  if (!res.ok) throw errorFor(res, 'Gravação do banco');
  const rows = await res.json();
  if (rows.length !== 1 || rows[0].revision !== revision + 1) throw new Error('Conflito de revisão; tente novamente.');
  return rows[0].revision;
}

const objectPath = key => '/storage/v1/object/' + encodeURIComponent(cloud.bucket) + '/' + encodeURIComponent(key);
export async function uploadObject(key, data, type) {
  const res = await supabaseRequest(objectPath(key), {
    method: 'POST', headers: { 'Content-Type': type, 'x-upsert': 'false' }, body: data,
  });
  if (!res.ok) throw errorFor(res, 'Upload');
}
export async function downloadObject(key) {
  const res = await supabaseRequest('/storage/v1/object/authenticated/' + encodeURIComponent(cloud.bucket) + '/' + encodeURIComponent(key));
  if (!res.ok) throw errorFor(res, 'Download');
  return Buffer.from(await res.arrayBuffer());
}
export async function deleteObject(key) {
  const res = await supabaseRequest('/storage/v1/object/' + encodeURIComponent(cloud.bucket), {
    method: 'DELETE', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ prefixes: [key] }),
  });
  if (!res.ok) throw errorFor(res, 'Remoção de arquivo');
}
export async function checkBucket() {
  const res = await supabaseRequest('/storage/v1/bucket/' + encodeURIComponent(cloud.bucket));
  if (!res.ok) throw errorFor(res, 'Verificação do bucket');
  const bucket = await res.json();
  if (bucket.public !== false) throw new Error('O bucket deve ser privado.');
}
