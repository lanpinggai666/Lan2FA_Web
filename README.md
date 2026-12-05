# Lan2FA Cloud — 端到端加密 2FA 验证器与同步服务端

与 **Lan2FA Windows (WinUI 3 + C++)** 客户端 100% 协议兼容的零知识端到端加密（E2EE）2FA Web 应用与 REST/OAuth 同步服务端。

## 核心特性

- **经典轻量架构**：原生 PHP 8.1+ (PSR-4) + MySQL 8.0 / MariaDB 10.5+ (100% PDO 预处理，`ATTR_EMULATE_PREPARES => false`) + 纯原生 HTML5/CSS3/ES2022（零构建步骤）。
- **Typecho 风格一键引导安装**：首次访问自动跳转 `/install.php`，4 步完成环境检测、建表、生成 256-bit `APP_SECRET`、注册 `lan2fa-windows` 客户端、写入 `config/config.php` 与 `storage/install.lock`；锁定后 `/install.php` 永久返回 `403 Forbidden`。
- **零知识 `.lanp` v1 端到端加密**：Web Crypto API (`PBKDF2-HMAC-SHA256` 300,000 次 + `AES-256-GCM` + 40 字节 AAD + 精确字节布局)，服务端仅存储密文与 SHA-256 校验和。
- **访客模式与无感云迁移**：未登录时自动分片存储于浏览器本地 Cookie（`lan2fa_g_meta` + `lan2fa_g_0..N`，每片 ≤ 3400B；开启应用锁后先 AES-256-GCM 加密）；登录后自动引导 LWW 合并上云并安全清理 Cookie。
- **Fluent Design System 2 + 移动端适配**：支持深浅三态主题、57 家内置服务商高清 SVG（含 `dark/` 夜间变体）、隐私隐藏模式（5 秒临时显示、切页/失焦/换周期立即回隐）、移动端底部 Tab 与 Bottom Sheet 抽屉、PWA 支持。
- **完整 Windows 客户端协议对接**：
  - `GET /api/v1/health`
  - `GET/POST /oauth/authorize`（RFC 7636 PKCE S256 + RFC 8252 `http://127.0.0.1:<port>/callback`）
  - `POST /api/v1/oauth/token`（Authorization Code + Refresh Token 轮换与重用吊销检测）
  - `GET /api/v1/auth/verify` / `POST /api/v1/auth/revoke`
  - `GET/PUT /api/v1/vault`（MySQL `FOR UPDATE` 乐观锁 + `409 Conflict` 自动合并）
  - 自部署 API Key（`lan2fa_live_...`，仅创建瞬间展示一次明文）

---

## 快速部署清单

### 1. 环境要求
- PHP **8.1+**（兼容 8.1 ～ 8.6），启用扩展：`pdo_mysql`、`openssl`、`curl`、`json`（无需 `mbstring`）
- MySQL **8.0+** 或 MariaDB **10.5+**
- HTTPS 证书（Web Crypto API、摄像头扫码与 Secure Cookie 均要求 HTTPS）

### 2. 上传与权限设置
1. 将项目文件上传至站点根目录（例如 `/var/www/lan2fa`）。
2. 确保 `storage/` 与 `config/` 目录对 PHP-FPM / Web 服务器用户可写（例如 `chown -R www-data:www-data storage config && chmod 750 storage config`）。

### 3. Web 服务器伪静态与安全规则
- **Apache**：启用 `mod_rewrite` 与 `mod_headers`，项目自带根目录 `.htaccess` 及敏感目录保护 `.htaccess`。
- **Nginx / 宝塔 / 1Panel**：参考 `nginx.conf.example`，务必配置禁止直接访问 `/app/`、`/config/`、`/storage/`、`/database/`、`/views/`，并将 `HTTP_AUTHORIZATION` 传递给 PHP-FPM。

### 4. 执行一键安装
1. 在浏览器访问 `https://你的域名/`，自动跳转至 `/install.php`。
2. 依次完成：环境检测 → 数据库配置（支持一键测试连接）→ 站点域名与管理员密码 → 可选的 Google/Microsoft OAuth、SMTP、人机验证（Cloudflare Turnstile / 极验 Geetest v4 / hCaptcha）。
3. 安装完成后 `storage/install.lock` 自动生成，再次访问 `/install.php` 将直接返回 `403 Forbidden`。

### 5. 第三方登录回调地址（管理后台 `/admin` 可随时修改）
- **Google OAuth Redirect URI**：`https://你的域名/auth/google/callback`
- **Microsoft OAuth Redirect URI**：`https://你的域名/auth/microsoft/callback`
- **Windows 客户端默认 OAuth Client ID**：`lan2fa-windows`
