/**
 * Emulação mínima do Firebase Storage (REST) usada pelo C.R.I.S. para
 * armazenar fotos de perfil (imagens de personagem vão em base64 no Firestore).
 *
 *   POST   /v0/b/:bucket/o?name=<caminho>       (uploadType=multipart)
 *   GET    /v0/b/:bucket/o/:path                (metadados)
 *   GET    /v0/b/:bucket/o/:path?alt=media      (download)
 *   DELETE /v0/b/:bucket/o/:path
 */
import crypto from 'node:crypto';
import { config } from './config.mjs';
import { uploadObject, downloadObject, deleteObject } from './supabase.mjs';
import { getDb, save } from './store.mjs';
import { currentUid } from './api.mjs';
import { readBody, sendJson, sendBuffer } from './http-util.mjs';

function safeRel(p) {
  return typeof p === 'string' && p.length <= 500 && /^[a-zA-Z0-9._/-]+$/.test(p) &&
    p.split('/').every(s => s && s !== '.' && s !== '..') ? p : '';
}
function metadataFor(bucket, objectPath) {
  const rec = getDb().files[bucket + '/' + objectPath];
  if (!rec || !rec.remoteKey) return null;
  return {
    name: objectPath, bucket, generation: rec.generation, metageneration: '1',
    contentType: rec.contentType, timeCreated: rec.timeCreated, updated: rec.updated,
    storageClass: 'STANDARD', size: String(rec.size), md5Hash: rec.md5Hash,
    downloadTokens: rec.token, fullPath: objectPath,
  };
}
// Não permitir HTML/SVG no mesmo domínio do aplicativo. Confirmar a assinatura
// real da mídia, além do MIME informado pelo cliente.
function imageType(buf) {
  if (buf.length >= 8 && buf.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) return 'image/png';
  if (buf.length >= 3 && buf[0] === 255 && buf[1] === 216 && buf[2] === 255) return 'image/jpeg';
  if (buf.length >= 12 && buf.toString('ascii',0,4) === 'RIFF' && buf.toString('ascii',8,12) === 'WEBP') return 'image/webp';
  if (buf.length >= 6 && ['GIF87a','GIF89a'].includes(buf.toString('ascii',0,6))) return 'image/gif';
  return null;
}

function parseMultipart(buf, boundary) {
  const delim = Buffer.from('--' + boundary);
  const parts = [];
  let start = buf.indexOf(delim);
  while (start >= 0) {
    const from = start + delim.length;
    const next = buf.indexOf(delim, from);
    if (next < 0) break;
    parts.push(buf.slice(from, next));
    start = next;
  }
  // remove CRLF inicial/final e separa cabeçalhos do corpo
  return parts.map(part => {
    let p = part;
    if (p.slice(0, 2).toString() === '\r\n') p = p.slice(2);
    if (p.slice(-2).toString() === '\r\n') p = p.slice(0, -2);
    const sep = p.indexOf('\r\n\r\n');
    if (sep < 0) return { headers: {}, body: p };
    const headersRaw = p.slice(0, sep).toString('utf8');
    const headers = {};
    for (const line of headersRaw.split('\r\n')) {
      const i = line.indexOf(':');
      if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
    }
    return { headers, body: p.slice(sep + 4) };
  });
}

export async function handleStorage(req, res, url) {
  const m = /^\/v0\/b\/([^/]+)\/o(?:\/(.+))?$/.exec(url.pathname);
  if (!m) return false;
  const uid = currentUid(req);
  if (!uid) return sendJson(res, 401, { error: { code: 401, message: 'unauthorized' } });
  const bucket = decodeURIComponent(m[1]);
  const objectPath = m[2] ? safeRel(decodeURIComponent(m[2])) : '';
  const method = req.method.toUpperCase();
  if (bucket !== config.storageBucket || (m[2] && !objectPath)) {
    return sendJson(res, 400, {error: { code:400, message:'invalid path' }});
  }

  if (method === 'POST' && objectPath === '') {
    const target = safeRel(url.searchParams.get('name') || '');
    if (!target) return sendJson(res, 400, { error: { code: 400, message: 'name obrigatório' } });
    const old = getDb().files[bucket + '/' + target];
    if (old && old.owner !== uid) return sendJson(res, 403, { error: {code:403,message:'forbidden'} });
    const buf = await readBody(req, 7 * 1024 * 1024);
    const contentTypeHeader = req.headers['content-type'] || '';
    let dataBuf = buf;
    if (contentTypeHeader.startsWith('multipart/')) {
      const boundary = /boundary=(?:"([^"]+)"|([^;]+))/.exec(contentTypeHeader);
      const b = boundary && (boundary[1] || boundary[2]);
      if (!b) return sendJson(res,400,{error:{code:400,message:'invalid multipart'}});
      const parts = parseMultipart(buf, b);
      const mediaPart = parts.find(p => !(p.headers['content-type'] || '').includes('application/json'));
      if (!mediaPart) return sendJson(res,400,{error:{code:400,message:'missing image'}});
      dataBuf = mediaPart.body;
    }
    if (dataBuf.length > 6 * 1024 * 1024) return sendJson(res,413,{error:{code:413,message:'max 6 MB'}});
    const contentType = imageType(dataBuf);
    if (!contentType) return sendJson(res,415,{error:{code:415,message:'PNG, JPEG, WEBP ou GIF'}});
    // Cada versão tem uma chave nova; só removemos a anterior após gravar o banco.
    const remoteKey = crypto.randomUUID();
    await uploadObject(remoteKey, dataBuf, contentType);
    const now = new Date().toISOString();
    getDb().files[bucket + '/' + target] = {
      owner: uid, remoteKey, contentType, size: dataBuf.length,
      md5Hash: crypto.createHash('md5').update(dataBuf).digest('base64'),
      generation: String(Date.now()), timeCreated: now, updated: now, token: crypto.randomUUID(),
    };
    save();
    if (old?.remoteKey) res.afterCommit(() => deleteObject(old.remoteKey));
    return sendJson(res, 200, metadataFor(bucket, target));
  }

  if (method === 'GET' && objectPath) {
    const rec = getDb().files[bucket + '/' + objectPath];
    const meta = metadataFor(bucket, objectPath);
    if (!meta) return sendJson(res, 404, { error: {code:404,message:'Not Found'} });
    if (url.searchParams.get('alt') === 'media') {
      const data = await downloadObject(rec.remoteKey);
      return sendBuffer(res, 200, data, rec.contentType, { 'Cache-Control':'private, no-store' });
    }
    return sendJson(res, 200, meta);
  }

  if (method === 'DELETE' && objectPath) {
    const rec = getDb().files[bucket + '/' + objectPath];
    if (!rec) return sendJson(res,200,{});
    if (rec.owner !== uid) return sendJson(res,403,{error:{code:403,message:'forbidden'}});
    delete getDb().files[bucket + '/' + objectPath];
    save();
    if (rec.remoteKey) res.afterCommit(() => deleteObject(rec.remoteKey));
    return sendJson(res,200,{});
  }
  return false;
}
