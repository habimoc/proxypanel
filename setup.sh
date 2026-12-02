#!/bin/bash
set -u
DIR=/opt/proxypanel
CADDYFILE=/etc/caddy/Caddyfile

echo '=== 1. 目录 ==='
mkdir -p "$DIR"
chmod 755 "$DIR"

echo '=== 2. 生成数据（随机密码）==='
PWD_OUT=$(node "$DIR/init.cjs" 2>&1)
echo "$PWD_OUT" | grep -v '^PASSWORD=' || true
NEWPW=$(echo "$PWD_OUT" | grep '^PASSWORD=' | sed 's/^PASSWORD=//')

echo '=== 3. 生成初始 Caddyfile ==='
node -e "
const fs = require('fs');
const d = JSON.parse(fs.readFileSync('$DIR/data.json','utf8'));
const out = [];
out.push('# 由反向代理面板自动生成，请勿手工编辑（会被覆盖）');
out.push('{');
if (d.email) out.push('\temail ' + d.email);
out.push('}');
out.push('');
if (d.panelDomain) {
  out.push('# 管理面板自身');
  out.push(d.panelDomain + ' {');
  out.push('\treverse_proxy 127.0.0.1:' + d.panelPort);
  out.push('}');
  out.push('');
}
for (const r of (d.routes||[])) {
  if (!r.enabled) continue;
  const host = r.https === false ? 'http://' + r.domain : r.domain;
  out.push('# ' + (r.note || r.domain));
  out.push(host + ' {');
  out.push('\treverse_proxy ' + r.target + ' {');
  out.push('\t\theader_up X-Real-IP {remote_host}');
  out.push('\t\theader_up X-Forwarded-For {remote_host}');
  out.push('\t\theader_up X-Forwarded-Proto {scheme}');
  out.push('\t}');
  out.push('}');
  out.push('');
}
fs.mkdirSync('/etc/caddy', {recursive:true});
fs.writeFileSync('$CADDYFILE', out.join('\n'), 'utf8');
console.log('  ok: $CADDYFILE');
"
echo '  --- 内容 ---'
cat "$CADDYFILE"

echo
echo '=== 4. 面板 systemd 服务 ==='
cat > /etc/systemd/system/proxypanel.service <<'EOF'
[Unit]
Description=Reverse proxy panel (Caddy)
After=network.target caddy.service
Wants=caddy.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/proxypanel
ExecStart=/usr/bin/node /opt/proxypanel/server.js
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal
SyslogIdentifier=proxypanel

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
echo '  ok'

echo
echo '=== 5. 启动面板 ==='
systemctl enable --now proxypanel
sleep 2
echo -n '  面板状态: '; systemctl is-active proxypanel
echo -n '  本地探测: '; curl -s -o /dev/null -w '%{http_code}\n' -m 5 http://127.0.0.1:8090/
echo -n '  面板日志: '; journalctl -u proxypanel -n 3 --no-pager | tail -2

echo
echo '=== 6. 配置校验并启动 Caddy ==='
caddy validate --config "$CADDYFILE" --adapter caddyfile 2>&1 | tail -3
systemctl enable caddy
systemctl restart caddy
sleep 4
echo -n '  Caddy 状态: '; systemctl is-active caddy
echo '  --- Caddy 日志 ---'
journalctl -u caddy -n 12 --no-pager | tail -12

echo
echo '=== 7. 端口 ==='
ss -ltnp 2>/dev/null | grep -E ':(80|443|8090)\b'

echo
echo '################ 登录信息 ################'
if [ -n "${NEWPW:-}" ]; then
  echo "  面板地址: https://admin.example.com  （证书申请需要 1 分钟）"
  echo "  备用地址: 用 SSH 隧道 -> http://127.0.0.1:8090"
  echo "  登录密码: $NEWPW"
else
  echo "  data.json 已存在，密码未变"
fi
echo '#########################################'
