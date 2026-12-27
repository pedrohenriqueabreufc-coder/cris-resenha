#!/usr/bin/env node
// Backend hospedado de uma única instância. Não inicia sem Supabase e nunca
// volta a usar disco local como fallback para o banco de produção.
import http from 'node:http';
import { config, checkCloudConfig } from './config.mjs';
import { loadCloud, flushCloud, isAvailable } from './store.mjs';
import { checkBucket } from './supabase.mjs';
import { serveStatic } from './static.mjs';
import { handleApi, currentUid } from './api.mjs';
import { handleFirebaseRest } from './firebase-rest.mjs';
import { handleStorage } from './storage.mjs';
import { renderLoginPage, safeReturn } from './login.mjs';
import { sendJson, baseUrl } from './http-util.mjs';

checkCloudConfig();
await loadCloud();
await checkBucket();

// As operações de estado são executadas em série. O cliente só recebe sucesso
// depois que a revisão correspondente foi confirmada no Supabase.
let queue = Promise.resolve();
let pending = 0;
let closing = false;
function enqueue(fn) {
  pending++;
  const task = queue.then(fn);
  queue = task.catch(() => {}).finally(() => { pending--; });
  return task;
}

function captureResponse() {
  const headers = {};
  let body, status = 200;
  const callbacks = [];
  return {
    get statusCode() { return status; },
    setHeader(k,v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    writeHead(code, h = {}) { status = code; for (const [k,v] of Object.entries(h)) this.setHeader(k,v); },
    end(v) { body = v; },
    afterCommit(cb) { callbacks.push(cb); },
    deliver(res) { res.writeHead(status, headers); res.end(body); },
    async cleanup() {
      for (const cb of callbacks) try { await cb(); } catch { console.warn('[storage] arquivo antigo não removido; limpeza pendente'); }
    },
  };
}

function sameOrigin(req) {
  if (['GET','HEAD','OPTIONS'].includes(req.method)) return true;
  const site = req.headers['sec-fetch-site'];
  if (site === 'cross-site') return false;
  const origin = req.headers.origin;
  if (origin) {
    try { return new URL(origin).origin === new URL(baseUrl(req)).origin; }
    catch { return false; }
  }
  return true; // SDKs/testes locais sem Origin, cookie SameSite=Lax.
}

async function dynamic(req, res, url) {
  if (url.pathname === '/__cris/login') {
    if (req.method !== 'GET') return sendJson(res,405,{error:'method-not-allowed'});
    return renderLoginPage(req, res, url);
  }
  if (url.pathname.startsWith('/api/')) {
    const handled = await handleApi(req,res,url);
    if (handled !== false) return;
  } else if (url.pathname.startsWith('/__fb/identity/') || url.pathname.startsWith('/__fb/securetoken/')) {
    const handled = await handleFirebaseRest(req,res,url);
    if (handled !== false) return;
  } else if (url.pathname.startsWith('/__fb/googleapis/') || url.pathname.startsWith('/__fb/firestore/')) {
    if (!currentUid(req)) return sendJson(res,401,{error:'unauthorized'});
    return sendJson(res,200,{});
  } else if (url.pathname.startsWith('/v0/b/')) {
    const handled = await handleStorage(req,res,url);
    if (handled !== false) return;
  }
  return sendJson(res,404,{error:'not-found'});
}

const server = http.createServer(async (req,res) => {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','same-origin');
  res.setHeader('X-Frame-Options','SAMEORIGIN');
  let url;
  try { url = new URL(req.url, 'http://localhost'); }
  catch { return sendJson(res,400,{error:'bad-request'}); }
  if (closing) return sendJson(res,503,{error:'restarting'});
  try {
    if (!sameOrigin(req)) return sendJson(res,403,{error:'forbidden-origin'});
    if (url.pathname === '/api/health') return sendJson(res,isAvailable()?200:503,{ok:isAvailable()});

    // Arquivos estáticos não passam pela fila, de modo que o bundle pode
    // carregar em paralelo. As APIs e dados privados exigem sessão.
    const dyn = url.pathname === '/__cris/login' || url.pathname.startsWith('/api/') ||
      url.pathname.startsWith('/__fb/') || url.pathname.startsWith('/v0/b/');
    if (!dyn) {
      if (!currentUid(req) && !/\.[a-z0-9]{1,8}$/i.test(url.pathname)) {
        res.writeHead(302,{Location:'/__cris/login?return='+encodeURIComponent(safeReturn(url.pathname+url.search)), 'Cache-Control':'no-store'});
        return res.end();
      }
      if (serveStatic(req,res,url)) return;
      return sendJson(res,404,{error:'not-found'});
    }

    if (pending >= 64) return sendJson(res,503,{error:'busy'});
    await enqueue(async () => {
      // Recarregar depois de falha; nunca inicializar em branco.
      if (!isAvailable()) await loadCloud();
      const captured = captureResponse();
      try {
        await dynamic(req,captured,url);
        await flushCloud();
      } catch (err) {
        // Descartar mutações não confirmadas ou reler revisão atual.
        try { await loadCloud(); } catch { /* serviço fica indisponível */ }
        throw err;
      }
      captured.deliver(res);
      await captured.cleanup();
    });
  } catch (err) {
    // Limitar diagnóstico ao status, sem dados pessoais ou credenciais.
    console.error('[request]', req.method, url.pathname.split('/').slice(0,3).join('/'), err.status || 'backend-error');
    if (!res.headersSent && !res.destroyed) sendJson(res,err.status || 503,{error:err.status===429?'too-many-attempts':'request-failed'});
    else if (!res.destroyed) res.end();
  }
});
server.requestTimeout=35000;
server.headersTimeout=15000;
server.listen(config.port,config.host,()=>console.log('CRIS Resenha hospedado; Supabase conectado na porta '+config.port));
function shutdown() {
  if (closing) return;
  closing = true;
  server.close();
  queue.finally(()=>process.exit(0));
  setTimeout(()=>process.exit(0),25000).unref();
}
process.on('SIGINT',shutdown);
process.on('SIGTERM',shutdown);
