/**
 * Página de login do self-host (/__cris/login) + OAuth opcional do Google.
 */
import { config } from './config.mjs';
import { sendText } from './http-util.mjs';

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function page({ title, body, script = '' }) {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<link rel="icon" href="/assets/cris-icon-CsAI_VB6.png">
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0f0b16; color: #fff3ff; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  .card { width: min(460px, 92vw); background: #17111f; border: 1px solid #3a2b52; border-radius: 16px; padding: 28px; }
  h1 { font-size: 1.35rem; margin: 0 0 6px; color: #c69cff; letter-spacing: .02em; }
  p.sub { margin: 0 0 18px; font-size: .85rem; color: #b9a8d0; }
  label { display: block; font-size: .75rem; text-transform: uppercase; letter-spacing: .08em; color: #b59be0; margin: 14px 0 6px; }
  input { width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid #3a2b52; background: #0f0b16; color: #fff; font-size: .95rem; }
  input:focus { outline: 2px solid #a347ff; outline-offset: 1px; }
  button { cursor: pointer; border: 0; border-radius: 8px; padding: 11px 14px; font-size: .92rem; font-weight: 600; }
  .primary { width: 100%; margin-top: 18px; background: #a347ff; color: #fff; }
  .primary:hover { background: #b566ff; }
  .ghost { width: 100%; margin-top: 10px; background: #2a1f3a; color: #e8d9ff; }
  .ghost:hover { background: #38294d; }
  .accounts { display: flex; flex-direction: column; gap: 8px; margin-bottom: 6px; max-height: 260px; overflow-y: auto; padding-right: 2px; }
  .account { display: flex; align-items: center; gap: 10px; background: #21172e; border: 1px solid #3a2b52; border-radius: 10px;
    padding: 9px 12px; text-align: left; color: inherit; width: 100%; }
  .account:hover { border-color: #a347ff; }
  .avatar { width: 32px; height: 32px; border-radius: 50%; background: #a347ff; display: grid; place-items: center; font-weight: 700; }
  .account small { display: block; color: #b9a8d0; font-weight: 400; }
  .account-count { margin: 6px 0 0; font-size: .72rem; color: #8d7aa8; }
  #acc-search { margin-bottom: 10px; }
  .divider { margin: 18px 0 4px; font-size: .72rem; text-transform: uppercase; letter-spacing: .12em; color: #7e6a9b; }
  .error { margin-top: 12px; color: #ff8f8f; font-size: .85rem; min-height: 1.1em; }
  .ok { margin-top: 12px; color: #8fffb0; font-size: .9rem; }
</style>
</head>
<body>
<div class="card">${body}</div>
<script>window.CRIS_API_KEY = ${JSON.stringify(config.apiKey)};</script>
<script src="/__cris/login-client.js"></script>
<script>${script}</script>
</body>
</html>`;
}

export function safeReturn(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') ||
      /[\\\r\n]/.test(value)) return '/';
  try { const parsed = new URL(value, 'https://example.invalid'); return parsed.origin === 'https://example.invalid' ? parsed.pathname + parsed.search + parsed.hash : '/'; }
  catch { return '/'; }
}

export function renderLoginPage(req, res, url) {
  const body = `
  <h1>C.R.I.S. — Entrar</h1>
  <p class="sub">Servidor privado · CRIS Resenha</p>
  <form id="form">
    <label for="email">E-mail</label>
    <input id="email" type="email" autocomplete="username" required>
    <label for="password">Senha</label>
    <input id="password" type="password" autocomplete="current-password" required>
    <button class="primary" type="submit" id="submit">Entrar</button>
  </form>
  <p class="sub" style="margin-top:16px">Solicite sua conta ao administrador do grupo.</p>
  <div class="error" id="error" role="status"></div>`;
  const target = JSON.stringify(safeReturn(url.searchParams.get('return'))).replace(/</g, '\\u003c');
  const script = `
  history.replaceState(null, '', '/__cris/login?return=' + encodeURIComponent(${target}));
  var form = document.getElementById('form');
  var errorEl = document.getElementById('error');
  var button = document.getElementById('submit');
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    button.disabled = true;
    errorEl.textContent = '';
    CrisLogin.login({ email: document.getElementById('email').value.trim(), password: document.getElementById('password').value })
      .then(function (data) { return CrisLogin.writeSession(data.user, data.tokens); })
      .then(function () { document.getElementById('password').value = ''; CrisLogin.finish(); })
      .catch(function (e) {
        errorEl.textContent = e.message === 'too-many-attempts' ? 'Muitas tentativas. Aguarde alguns minutos.' :
         e.message === 'invalid-credentials' ? 'E-mail ou senha incorretos.' : 'Não foi possível entrar. Tente novamente.';
        button.disabled = false;
      });
  });`;
  sendText(res, 200, page({ title: 'Entrar — C.R.I.S.', body, script }), 'text/html; charset=utf-8');
}
