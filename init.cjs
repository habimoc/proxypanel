'use strict';
const fs = require('fs');
const crypto = require('crypto');

const DIR = '/opt/proxypanel';
const DATA = DIR + '/data.json';

const pw = crypto.randomBytes(6).toString('base64url').replace(/[-_]/g, 'x');
const salt = crypto.randomBytes(16).toString('hex');
const hash = crypto.scryptSync(pw, salt, 64).toString('hex');

const data = {
  secret: crypto.randomBytes(32).toString('hex'),
  password: { salt, hash },
  email: 'admin@example.com',
  panelDomain: 'admin.example.com',
  panelPort: 8090,
  routes: [
    {
      id: crypto.randomBytes(5).toString('hex'),
      domain: 'blog.example.com',
      target: '127.0.0.1:60006',
      note: '博客（frp 隧道 60006，示例）',
      https: true,
      enabled: true,
    },
  ],
};

if (fs.existsSync(DATA)) {
  console.log('data.json 已存在，未覆盖');
  console.log('PASSWORD=(保持原密码)');
  process.exit(0);
}

fs.mkdirSync(DIR, { recursive: true });
fs.writeFileSync(DATA, JSON.stringify(data, null, 2), 'utf8');
fs.chmodSync(DATA, 0o600);
console.log('PASSWORD=' + pw);
