'use strict';

/**
 * 反向代理管理面板（Caddy）
 * 监听 127.0.0.1:8090，由 Caddy 反代成 https://admin.xxx 访问
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync } = require('child_process');

const APP_DIR = '/opt/proxypanel';
const DATA_FILE = path.join(APP_DIR, 'data.json');
const CADDYFILE = '/etc/caddy/Caddyfile';
const PORT = Number(process.env.PANEL_PORT || 8090);
const HOST = process.env.PANEL_HOST || '127.0.0.1';
const COOKIE = 'pp_session';
const TTL = 1000 * 60 * 60 * 12;

/* ---------------- 数据 ---------------- */

function loadData() {
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}
function saveData(d) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(d, null, 2), 'utf8');
}

function hashPw(pw, salt) {
  return crypto.scryptSync(String(pw), salt, 64).toString('hex');
}
function checkPw(d, pw) {
  const cand = Buffer.from(hashPw(pw, d.password.salt), 'hex');
  const exp = Buffer.from(d.password.hash, 'hex');
  return cand.length === exp.length && crypto.timingSafeEqual(cand, exp);
}

function sign(d, payload) {
  return crypto.createHmac('sha256', d.secret).update(payload).digest('base64url');
}
function makeToken(d) {
  const exp = String(Date.now() + TTL);
  return exp + '.' + sign(d, exp);
}
function verifyToken(d, token) {
  if (typeof token !== 'string') return false;
  const i = token.lastIndexOf('.');
  if (i < 1) return false;
  const exp = token.slice(0, i);
  const mac = token.slice(i + 1);
  if (!/^\d{10,16}$/.test(exp)) return false;
  if (Number(exp) < Date.now()) return false;
  const expect = sign(d, exp);
  const a = Buffer.from(mac);
  const b = Buffer.from(expect);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* ---------------- Caddyfile 生成 ---------------- */

function renderCaddy(d) {
  const out = [];
  out.push('# 由反向代理面板自动生成，请勿手工编辑（会被覆盖）');
  out.push('{');
  if (d.email) out.push('\temail ' + d.email);
  out.push('}');
  out.push('');

  if (d.panelDomain) {
    out.push('# 管理面板自身');
    out.push(d.panelDomain + ' {');
    out.push('\treverse_proxy 127.0.0.1:' + (d.panelPort || PORT));
    out.push('}');
    out.push('');
  }

  for (const r of d.routes || []) {
    if (!r.enabled) continue;
    const host = r.https === false ? 'http://' + r.domain : r.domain;
    out.push('# ' + (r.note || r.domain));
    out.push(host + ' {');
    if (r.rootPath) {
      out.push('\t@homepath path /');
      out.push('\trewrite @homepath ' + r.rootPath);
    }
    out.push('\treverse_proxy ' + r.target + ' {');
    out.push('\t\theader_up X-Real-IP {remote_host}');
    out.push('\t\theader_up X-Forwarded-For {remote_host}');
    out.push('\t\theader_up X-Forwarded-Proto {scheme}');
    out.push('\t\theader_down -Server');
    out.push('\t\theader_down -Via');
    out.push('\t\theader_down -X-Powered-By');
    out.push('\t}');
    out.push('}');
    out.push('');
  }
  return out.join('\n');
}

function syncNftables(d) {
  try {
    const protectedPorts = new Set([22, 80, 443, 7000, 61009, 8090, 2019, 18090, 7500, 60002, 60003]);
    const ports = new Set();
    for (const r of d.routes || []) {
      if (!r.enabled || !r.target) continue;
      const m = String(r.target).trim().match(/^(?:127\.0\.0\.1|localhost):(\d+)$/);
      if (m) {
        const port = Number(m[1]);
        if (port > 0 && port <= 65535 && !protectedPorts.has(port)) {
          ports.add(port);
        }
      }
    }
    const sorted = Array.from(ports).sort((a, b) => a - b);
    const dropRule = sorted.length
      ? `        iif != "lo" tcp dport { ${sorted.join(', ')} } drop\n`
      : '';
    const nftConf = `#!/usr/sbin/nft -f\n\nflush ruleset\n\ntable inet filter {\n    chain input {\n        type filter hook input priority 0; policy accept;\n        iif "lo" accept\n        ct state established,related accept\n${dropRule}    }\n}\n`;
    fs.writeFileSync('/etc/nftables.conf', nftConf, 'utf8');
    execSync('nft -f /etc/nftables.conf', { encoding: 'utf8' });
  } catch (e) {
    console.error('syncNftables error:', e.message);
  }
}

function writeCaddy(d) {
  const conf = renderCaddy(d);
  fs.mkdirSync('/etc/caddy', { recursive: true });
  fs.writeFileSync(CADDYFILE, conf, 'utf8');
  syncNftables(d);
  return conf;
}

function reloadCaddy() {
  try {
    execSync('caddy validate --config ' + CADDYFILE + ' --adapter caddyfile 2>&1', { encoding: 'utf8' });
  } catch (e) {
    throw new Error('配置校验失败：' + (e.stdout || e.message));
  }
  let active = '';
  try {
    active = execSync('systemctl is-active caddy 2>&1', { encoding: 'utf8' }).trim();
  } catch (e) {}
  try {
    if (active === 'active') {
      execSync('caddy reload --config ' + CADDYFILE + ' --adapter caddyfile --force 2>&1', { encoding: 'utf8' });
    } else {
      execSync('systemctl restart caddy 2>&1', { encoding: 'utf8' });
    }
  } catch (e) {
    throw new Error('重载失败：' + (e.stdout || e.message));
  }
}

function caddyStatus() {
  let st = 'unknown';
  let ver = '';
  try {
    st = execSync('systemctl is-active caddy 2>&1', { encoding: 'utf8' }).trim();
  } catch (e) {
    st = 'inactive';
  }
  try {
    ver = execSync('caddy version 2>&1', { encoding: 'utf8' }).trim().split(' ')[0];
  } catch (e) {}
  let log = '';
  try {
    log = execSync('journalctl -u caddy -n 8 --no-pager 2>&1', { encoding: 'utf8' });
  } catch (e) {}
  return { status: st, version: ver, log: log.split('\n').slice(-8).join('\n') };
}

/* ---------------- 工具 ---------------- */

function send(res, code, body, headers) {
  const h = Object.assign({ 'Content-Type': 'text/html; charset=utf-8' }, headers || {});
  res.writeHead(code, h);
  res.end(body);
}
function json(res, code, obj, headers) {
  send(res, code, JSON.stringify(obj), Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, headers || {}));
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > (limit || 262144)) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function isLogged(req, d) {
  return verifyToken(d, parseCookies(req)[COOKIE]);
}
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function validDomain(s) {
  return /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i.test(String(s || '').trim());
}
function validTarget(s) {
  const t = String(s || '').trim();
  if (/^[a-z0-9.-]+:\d{1,5}$/i.test(t)) return true;
  if (/^https?:\/\/[a-z0-9.-]+(:\d{1,5})?(\/.*)?$/i.test(t)) return true;
  return false;
}

/* ---------------- 页面 ---------------- */

const BASE_CSS = `
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:#eef1f5;color:#1f2937;font-size:15px;line-height:1.7}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;
background-image:linear-gradient(rgba(100,116,139,.10) 1px,transparent 1px),linear-gradient(90deg,rgba(100,116,139,.10) 1px,transparent 1px);
background-size:38px 38px;mask-image:radial-gradient(ellipse 90% 70% at 50% 0%,#000 35%,transparent 85%);
-webkit-mask-image:radial-gradient(ellipse 90% 70% at 50% 0%,#000 35%,transparent 85%)}
.wrap{max-width:920px;margin:0 auto;padding:0 18px}
header{position:sticky;top:0;z-index:20;background:rgba(255,255,255,.78);backdrop-filter:blur(14px);
border-bottom:1px solid rgba(15,23,42,.07)}
.hd{display:flex;align-items:center;justify-content:space-between;height:60px}
.brand{display:flex;align-items:center;gap:9px;font-weight:700}
.logo{width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,#0fb3a8,#2563eb);display:grid;place-items:center;color:#fff;font-size:14px}
.card{background:#fff;border:1px solid rgba(15,23,42,.07);border-radius:16px;box-shadow:0 2px 10px rgba(15,23,42,.045)}
h1{font-size:1.3rem;margin:26px 0 16px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button{font:inherit;font-size:.86rem;padding:9px 15px;border-radius:10px;border:1px solid rgba(15,23,42,.12);
background:#fff;color:#1f2937;cursor:pointer;transition:.15s}
button:hover{background:#f6f8fa;border-color:rgba(15,23,42,.2)}
button.primary{background:linear-gradient(135deg,#0fb3a8,#2563eb);border-color:transparent;color:#fff;font-weight:600}
button.primary:hover{filter:brightness(1.06)}
button.danger{color:#c2410c;border-color:rgba(194,65,12,.28)}
button.danger:hover{background:rgba(194,65,12,.07)}
button.sm{padding:6px 11px;font-size:.79rem}
input,select,textarea{font:inherit;font-size:.9rem;padding:10px 12px;border-radius:10px;border:1px solid rgba(15,23,42,.12);
background:#f8fafc;color:#1f2937;width:100%;transition:.15s}
input:focus,textarea:focus{outline:none;background:#fff;border-color:#0fb3a8;box-shadow:0 0 0 3px rgba(15,179,168,.14)}
label{display:flex;flex-direction:column;gap:6px;font-size:.8rem;font-weight:600;color:#4b5563}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th{text-align:left;font-size:.72rem;letter-spacing:.08em;text-transform:uppercase;color:#9aa3af;
padding:11px 14px;background:#f6f8fa;border-bottom:1px solid rgba(15,23,42,.07)}
td{padding:13px 14px;border-bottom:1px solid rgba(15,23,42,.06);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr:hover{background:#f8fafc}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.84rem}
.tag{display:inline-block;font-size:.7rem;font-weight:600;padding:2px 8px;border-radius:5px;
background:rgba(15,179,168,.12);color:#0a8f86}
.tag.off{background:rgba(107,114,128,.12);color:#6b7280}
.tag.warn{background:rgba(220,38,38,.10);color:#dc2626}
.muted{color:#9aa3af;font-size:.78rem}
.msg{min-height:1.2em;font-size:.84rem;color:#c2410c;margin:4px 0 0}
.msg.ok{color:#15803d}
.modal{position:fixed;inset:0;background:rgba(15,23,42,.42);display:flex;align-items:center;justify-content:center;
padding:18px;z-index:50}
.modal[hidden]{display:none}
.modal-box{background:#fff;border-radius:16px;padding:24px;width:min(480px,100%);box-shadow:0 20px 60px rgba(15,23,42,.25)}
.modal-box h3{margin:0 0 16px;font-size:1.05rem}
.form{display:flex;flex-direction:column;gap:13px}
.actions{display:flex;gap:8px;justify-content:flex-end;margin-top:6px}
.chk{flex-direction:row;align-items:center;gap:8px;font-weight:500}
.chk input{width:16px;height:16px;flex:none}
pre.log{background:#0f172a;color:#cbd5e1;padding:14px;border-radius:10px;font-size:.76rem;
overflow:auto;max-height:180px;margin:0;white-space:pre-wrap}
@media(max-width:640px){
  .hide-sm{display:none}
  td,th{padding:10px}
}
`;

function loginPage(err) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>反代面板 · 登录</title><style>${BASE_CSS}
.auth{max-width:360px;margin:80px auto;padding:28px}
</style></head><body>
<div class="wrap"><div class="card auth">
<h1 style="margin:0 0 6px;font-size:1.25rem">反向代理面板</h1>
<p class="muted" style="margin:0 0 22px">输入管理密码继续</p>
<form class="form" id="f">
<label>管理密码<input type="password" id="pw" autofocus required autocomplete="current-password"></label>
<button class="primary" type="submit">登录</button>
<p class="msg" id="msg">${err ? esc(err) : ''}</p>
</form></div></div>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msg = document.getElementById('msg');
  msg.textContent = '';
  const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({password: document.getElementById('pw').value})});
  const d = await r.json().catch(()=>({}));
  if (r.ok) location.reload(); else msg.textContent = d.error || '登录失败';
});
</script></body></html>`;
}

function panelPage(d, st) {
  const rows = (d.routes || [])
    .map(
      (r) => `<tr data-id="${esc(r.id)}">
      <td><strong>${esc(r.domain)}</strong>${r.https === false ? ' <span class="tag warn">HTTP</span>' : ''}
        ${r.note ? `<div class="muted">${esc(r.note)}</div>` : ''}</td>
      <td class="mono">${esc(r.target)}${r.rootPath ? '<div class="muted">打开 → ' + esc(r.rootPath) + '</div>' : ''}</td>
      <td>${r.enabled ? '<span class="tag">已启用</span>' : '<span class="tag off">已停用</span>'}</td>
      <td style="text-align:right;white-space:nowrap">
        <button class="sm" data-act="edit">编辑</button>
        <button class="sm" data-act="toggle">${r.enabled ? '停用' : '启用'}</button>
        <button class="sm danger" data-act="del">删除</button>
      </td>
    </tr>`
    )
    .join('');

  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>反向代理面板</title><style>${BASE_CSS}</style></head><body>
<header><div class="wrap hd">
  <div class="brand"><span class="logo">⇄</span><span>反向代理面板</span></div>
  <div class="row">
    <span class="muted hide-sm">Caddy ${esc(st.version)} · ${esc(st.status)}</span>
    <button class="sm" id="logout">退出</button>
  </div>
</div></header>

<div class="wrap">
  <div class="row" style="justify-content:space-between;margin:26px 0 14px">
    <h1 style="margin:0">反代规则 <span class="muted" style="font-size:.8rem">共 ${(d.routes || []).length} 条</span></h1>
    <div class="row">
      <button id="add" class="primary">+ 添加规则</button>
      <button id="reload">重载 Caddy</button>
    </div>
  </div>

  <div class="card" style="overflow:hidden">
    ${rows ? `<table><thead><tr>
      <th>域名</th><th>转发到</th><th>状态</th><th style="text-align:right">操作</th>
    </tr></thead><tbody id="rows">${rows}</tbody></table>`
      : '<p class="muted" style="padding:30px;text-align:center;margin:0">还没有规则，点右上角「添加规则」开始</p>'}
  </div>

  <p class="msg" id="msg"></p>

  <h1 style="font-size:1rem;margin-top:30px">当前生效的 Caddyfile</h1>
  <pre class="log" id="conf">${esc(fs.readFileSync(CADDYFILE, 'utf8'))}</pre>

  <h1 style="font-size:1rem">Caddy 日志（最近 8 行）</h1>
  <pre class="log">${esc(st.log)}</pre>
  <p class="muted" style="margin:18px 0 40px">面板只监听 127.0.0.1:${d.panelPort || PORT}，通过 https://${esc(d.panelDomain || '你的域名')} 访问</p>
</div>

<div class="modal" id="modal" hidden>
  <div class="modal-box">
    <h3 id="mtitle">添加规则</h3>
    <form class="form" id="mf">
      <input type="hidden" id="f-id">
      <label>域名（不含 http://）<input id="f-domain" placeholder="blog.example.com" required></label>
      <label>转发到（IP:端口 或 URL）<input id="f-target" placeholder="127.0.0.1:60006" required></label>
      <label>备注（可选）<input id="f-note" placeholder="博客 / NAS 面板…"></label>
      <label>打开时显示路径（可选）<input id="f-rootpath" placeholder="例如 /tools，留空则显示首页"></label>
      <label class="chk"><input type="checkbox" id="f-https" checked> 启用 HTTPS（自动申请证书）</label>
      <label class="chk"><input type="checkbox" id="f-enabled" checked> 启用这条规则</label>
      <div class="actions">
        <button type="button" id="cancel">取消</button>
        <button type="submit" class="primary">保存</button>
      </div>
    </form>
  </div>
</div>

<script>
const ROUTES = ${JSON.stringify(d.routes || [])};
const msg = document.getElementById('msg');
const modal = document.getElementById('modal');
const mf = document.getElementById('mf');
let editingId = null;

function setMsg(t, ok) { msg.textContent = t || ''; msg.className = 'msg' + (ok ? ' ok' : ''); }

function openModal(route) {
  editingId = route ? route.id : null;
  document.getElementById('mtitle').textContent = route ? '编辑规则' : '添加规则';
  document.getElementById('f-id').value = route ? route.id : '';
  document.getElementById('f-domain').value = route ? route.domain : '';
  document.getElementById('f-target').value = route ? route.target : '';
  document.getElementById('f-note').value = route ? (route.note || '') : '';
  document.getElementById('f-rootpath').value = route ? (route.rootPath || '') : '';
  document.getElementById('f-https').checked = route ? route.https !== false : true;
  document.getElementById('f-enabled').checked = route ? !!route.enabled : true;
  modal.hidden = false;
  setTimeout(() => document.getElementById('f-domain').focus(), 30);
}
function closeModal() { modal.hidden = true; }

document.getElementById('add').addEventListener('click', () => openModal(null));
document.getElementById('cancel').addEventListener('click', closeModal);
modal.addEventListener('click', (e) => { if (e.target === modal) closeModal(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

mf.addEventListener('submit', async (e) => {
  e.preventDefault();
  const payload = {
    id: document.getElementById('f-id').value || undefined,
    domain: document.getElementById('f-domain').value.trim(),
    target: document.getElementById('f-target').value.trim(),
    note: document.getElementById('f-note').value.trim(),
    rootPath: document.getElementById('f-rootpath').value.trim(),
    https: document.getElementById('f-https').checked,
    enabled: document.getElementById('f-enabled').checked,
  };
  const r = await fetch('/api/routes', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify(payload)});
  const d = await r.json().catch(()=>({}));
  if (r.ok) { closeModal(); location.reload(); }
  else setMsg(d.error || '保存失败');
});

document.querySelectorAll('#rows [data-act]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const id = btn.closest('tr').getAttribute('data-id');
    const route = ROUTES.find((x) => x.id === id);
    const act = btn.getAttribute('data-act');
    if (act === 'edit') return openModal(route);
    if (act === 'toggle') {
      const r = await fetch('/api/routes/' + encodeURIComponent(id) + '/toggle', {method:'POST'});
      if (r.ok) location.reload(); else setMsg('操作失败');
      return;
    }
    if (act === 'del') {
      if (!confirm('确定删除 ' + route.domain + ' 这条规则？')) return;
      const r = await fetch('/api/routes/' + encodeURIComponent(id), {method:'DELETE'});
      if (r.ok) location.reload(); else setMsg('删除失败');
    }
  });
});

document.getElementById('reload').addEventListener('click', async () => {
  setMsg('正在重载…', true);
  const r = await fetch('/api/reload', {method:'POST'});
  const d = await r.json().catch(()=>({}));
  if (r.ok) { setMsg('已重载 ✓', true); setTimeout(()=>location.reload(), 700); }
  else setMsg(d.error || '重载失败');
});

document.getElementById('logout').addEventListener('click', async () => {
  await fetch('/api/logout', {method:'POST'});
  location.reload();
});
</script>
</body></html>`;
}

/* ---------------- HTTP ---------------- */

const server = http.createServer(async (req, res) => {
  let data;
  try {
    data = loadData();
  } catch (e) {
    return send(res, 500, 'data.json 读取失败: ' + e.message);
  }

  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const method = req.method;

  try {
    if (p === '/api/login' && method === 'POST') {
      const body = JSON.parse((await readBody(req)) || '{}');
      if (checkPw(data, body.password || '')) {
        const token = makeToken(data);
        return json(res, 200, { ok: true }, {
          'Set-Cookie': COOKIE + '=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + Math.floor(TTL / 1000) + '; Secure',
        });
      }
      return json(res, 401, { error: '密码不对' });
    }

    if (p === '/api/logout' && method === 'POST') {
      return json(res, 200, { ok: true }, { 'Set-Cookie': COOKIE + '=; Path=/; Max-Age=0' });
    }

    const logged = isLogged(req, data);

    if (p.startsWith('/api/') && !logged) return json(res, 401, { error: '请先登录' });

    if (p === '/api/routes' && method === 'POST') {
      const b = JSON.parse((await readBody(req)) || '{}');
      if (!validDomain(b.domain)) return json(res, 400, { error: '域名格式不对（不要带 http://）' });
      if (!validTarget(b.target)) return json(res, 400, { error: '目标格式不对，应该像 127.0.0.1:60006' });
      const rootPath = String(b.rootPath || '').trim();
      if (rootPath && !/^\/[A-Za-z0-9/_\-.?=&%]*$/.test(rootPath)) {
        return json(res, 400, { error: '路径要以 / 开头，例如 /tools' });
      }
      const dup = (data.routes || []).find((r) => r.domain === b.domain && r.id !== b.id);
      if (dup) return json(res, 409, { error: '这个域名已经有规则了' });

      if (b.id) {
        const r = data.routes.find((x) => x.id === b.id);
        if (!r) return json(res, 404, { error: '规则不存在' });
        Object.assign(r, {
          domain: b.domain,
          target: b.target,
          note: b.note || '',
          rootPath: rootPath,
          https: !!b.https,
          enabled: !!b.enabled,
        });
      } else {
        data.routes = data.routes || [];
        data.routes.push({
          id: crypto.randomBytes(5).toString('hex'),
          domain: b.domain,
          target: b.target,
          note: b.note || '',
          rootPath: rootPath,
          https: !!b.https,
          enabled: !!b.enabled,
        });
      }
      saveData(data);
      writeCaddy(data);
      try {
        reloadCaddy();
      } catch (e) {
        return json(res, 500, { error: '保存了但重载失败：' + e.message });
      }
      return json(res, 200, { ok: true });
    }

    if (p.startsWith('/api/routes/') && method === 'DELETE') {
      const id = decodeURIComponent(p.slice('/api/routes/'.length));
      data.routes = (data.routes || []).filter((r) => r.id !== id);
      saveData(data);
      writeCaddy(data);
      try {
        reloadCaddy();
      } catch (e) {
        return json(res, 500, { error: '删除成功但重载失败：' + e.message });
      }
      return json(res, 200, { ok: true });
    }

    if (p.startsWith('/api/routes/') && p.endsWith('/toggle') && method === 'POST') {
      const id = decodeURIComponent(p.slice('/api/routes/'.length, -'/toggle'.length));
      const r = (data.routes || []).find((x) => x.id === id);
      if (!r) return json(res, 404, { error: '规则不存在' });
      r.enabled = !r.enabled;
      saveData(data);
      writeCaddy(data);
      try {
        reloadCaddy();
      } catch (e) {
        return json(res, 500, { error: '操作成功但重载失败：' + e.message });
      }
      return json(res, 200, { ok: true });
    }

    if (p === '/api/reload' && method === 'POST') {
      writeCaddy(data);
      try {
        reloadCaddy();
      } catch (e) {
        return json(res, 500, { error: e.message });
      }
      return json(res, 200, { ok: true });
    }

    if (p === '/api/status') {
      return json(res, 200, caddyStatus());
    }

    if (p === '/login') return send(res, 200, loginPage(''));
    if (p === '/' || p === '/index.html') {
      if (!logged) return send(res, 200, loginPage(''));
      return send(res, 200, panelPage(data, caddyStatus()));
    }

    send(res, 404, 'not found');
  } catch (e) {
    console.error('[ERR]', e);
    if (!res.headersSent) json(res, 500, { error: e.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log('反向代理面板已启动: http://' + HOST + ':' + PORT);
});
