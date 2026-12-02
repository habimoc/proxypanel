# ProxyPanel — 轻量级 Caddy 反向代理管理面板

基于 Node.js（零第三方依赖）实现的轻量级 Caddy 反向代理管理面板，适用于搭配 FRP / 内网穿透服务器使用。面板默认仅监听本机 `127.0.0.1:8090`，由 Caddy 自动签发 HTTPS 证书并对外提供管理入口。

---

## 目录结构

- `server.js`：面板主程序（HTTP 服务、登录鉴权、规则增删改查、生成 `/etc/caddy/Caddyfile`、重载 Caddy、自动同步 `nftables` 防火墙规则）
- `init.cjs`：初始化脚本，生成 `/opt/proxypanel/data.json`（含随机登录密码与默认配置）
- `setup.sh`：一键部署脚本，初始化数据、生成初始 `Caddyfile`、注册 `proxypanel.service` 并启动 Caddy
- `README.md`：本说明文档

---

## 核心特性与本次定制改动

### 1. 自动隐藏后端指纹头
在 `server.js` 的 `renderCaddy()` 中，所有反代规则会自动附加以下响应头清理指令，隐藏后端服务类型与版本号：
```caddyfile
header_down -Server
header_down -Via
header_down -X-Powered-By
```

### 2. 自动屏蔽外网 `IP + 端口` 直连（`syncNftables`）
在 `server.js` 中新增了 `syncNftables(d)` 函数，并在每次 `writeCaddy(d)` 时自动执行：
- 遍历 `data.json` 中所有 **已启用（`enabled: true`）** 的规则；
- 匹配转发目标为 `127.0.0.1:<端口>` 或 `localhost:<端口>` 的端口号；
- 自动生成 `/etc/nftables.conf` 并执行 `nft -f /etc/nftables.conf` 热更新防火墙：
  - 允许本机回环（`iif "lo" accept`），确保 Caddy 可正常转发到 `127.0.0.1:<端口>`；
  - 保留已建立连接（`ct state established,related accept`）；
  - 禁止外网（`iif != "lo"`）直接访问这些已绑定域名的端口，强制只能通过 HTTPS 域名访问；
- **内置关键端口白名单**（不会被自动拦截）：
  `22`、`80`、`443`、`7000`、`61009`、`8090`、`2019`、`18090`、`7500`、`60002`、`60003`。

> **使用注意**：在面板添加规则时，**「转发到」请填写 `127.0.0.1:端口`**（不要填公网 IP），这样才会自动触发屏蔽外网 `IP + 端口` 直连。

---

## 部署与运维

### 前置依赖
- Linux（Debian / Ubuntu）
- Node.js（建议 v18+）
- Caddy v2
- `nftables`（`apt install nftables`）

### 一键部署
将本目录文件上传至服务器 `/opt/proxypanel` 后执行：
```bash
cd /opt/proxypanel
chmod +x setup.sh
bash setup.sh
```
部署完成后，终端会输出初始登录密码（数据文件位于 `/opt/proxypanel/data.json`）。

### 常用管理命令
```bash
# 查看面板运行状态与日志
systemctl status proxypanel
journalctl -u proxypanel -n 50 --no-pager

# 查看 Caddy 状态与日志
systemctl status caddy
journalctl -u caddy -n 50 --no-pager

# 查看当前生效的 nftables 防火墙规则
nft list ruleset
```
