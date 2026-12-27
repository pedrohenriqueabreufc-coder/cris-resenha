import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, '..');

function loadEnvFile(file) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
    if (!m) continue;
    if (process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}
loadEnvFile(path.join(ROOT, '.env'));

export const config = {
  port: Number(process.env.PORT || 8080),
  host: process.env.HOST || '0.0.0.0',
  /** URL pública (ex.: https://cris.meudominio.com). Vazio = deduzir do request. */
  publicUrl: (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, ''),
  dataDir: process.env.DATA_DIR || path.join(ROOT, 'data'),
  publicDir: path.join(ROOT, 'public'),
  projectId: process.env.FIREBASE_PROJECT_ID || 'cris-ordem-paranormal',
  apiKey: process.env.FIREBASE_API_KEY || 'AIzaSyADXkE6U5j_hlSRxK3nfqyylmPXgUeGWsQ',
  storageBucket: process.env.FIREBASE_STORAGE_BUCKET || 'cris-ordem-paranormal.appspot.com',
  googleClientId: process.env.GOOGLE_CLIENT_ID || '',
  googleClientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
  adminEmails: (process.env.ADMIN_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
  allowedEmails: (process.env.ALLOWED_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
  tokenTtlSeconds: Number(process.env.TOKEN_TTL_SECONDS || 60 * 60 * 24 * 7),
  cookieName: 'cris_session',
};

export function dataPath(...parts) {
  return path.join(config.dataDir, ...parts);
}

export function randomId(prefix = '') {
  return prefix + crypto.randomBytes(12).toString('hex');
}

/** ID no estilo Firestore (20 chars alfanuméricos). */
export function firestoreId() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.randomBytes(20);
  let out = '';
  for (let i = 0; i < 20; i++) out += chars[bytes[i] % chars.length];
  return out;
}

export function b64url(input) {
  return Buffer.from(input).toString('base64url');
}

// Configuração obrigatória do servidor hospedado.
export const cloud = {
  url: (process.env.SUPABASE_URL || '').replace(/\/+$/, ''),
  publishableKey: process.env.SUPABASE_PUBLISHABLE_KEY || '',
  secretKey: process.env.SUPABASE_SECRET_KEY || '',
  bucket: process.env.SUPABASE_STORAGE_BUCKET || 'cris-uploads',
  jwtSecret: process.env.JWT_SECRET || '',
};
export function checkCloudConfig() {
  const missing = Object.entries(cloud).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) throw new Error('Configuração Supabase incompleta: ' + missing.join(', '));
  const parsed = new URL(cloud.url);
  const testLocal = process.env.NODE_ENV === 'test' && parsed.hostname === '127.0.0.1';
  if ((!testLocal && (parsed.protocol !== 'https:' || !parsed.hostname.endsWith('.supabase.co'))) ||
      parsed.pathname !== '/' || parsed.search || parsed.hash || parsed.username || parsed.password) {
    throw new Error('SUPABASE_URL deve ser a URL HTTPS raiz do projeto.');
  }
  if (!cloud.publishableKey.startsWith('sb_publishable_') || !cloud.secretKey.startsWith('sb_secret_')) {
    throw new Error('Use as chaves publishable e secret atuais do Supabase.');
  }
  if (!config.allowedEmails.length || config.allowedEmails.some(email => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))) throw new Error('Configure ALLOWED_EMAILS com os e-mails dos membros autorizados.');
  if (cloud.jwtSecret.length < 32) throw new Error('JWT_SECRET precisa de pelo menos 32 caracteres aleatórios.');
  if (!/^[a-z0-9-]+$/.test(cloud.bucket)) throw new Error('Bucket inválido.');
  if (!Number.isFinite(config.tokenTtlSeconds) || config.tokenTtlSeconds < 300 ||
    config.tokenTtlSeconds > 2592000) throw new Error('TOKEN_TTL_SECONDS fora dos limites.');
}
