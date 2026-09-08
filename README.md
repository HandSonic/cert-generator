# cert-generator-v2

基于 **Nuxt 4** 和 **Nuxt UI 4** 的证书生成管理工具，支持 RSA、ECC、Ed25519 和国密 SM2 算法。适合在本地、内网或受控环境中管理测试证书、根证书和格式转换流程。

## 功能特性

- 生成自签名证书和根证书
- 使用已有的根证书签发子证书
- 支持多种密钥算法：RSA 2048/4096, ECC P-256/P-384/P-521, ED25519, SM2(国密)
- 证书格式转换：PEM, DER, PKCS#7, PKCS#12
- 证书/CSR/CRL文件查看器
- 可选用户名密码登录，支持环境变量托管或本地哈希存储
- Docker 部署和数据持久化
- SM2 国密算法支持（需要 OpenSSL 3.0+）

## 技术栈

- [Nuxt 4](https://nuxt.com/) - Vue.js 全栈框架
- [Nuxt UI 4](https://ui.nuxt.com/) - 现代化 UI 组件库
- [Tailwind CSS](https://tailwindcss.com/) - CSS 框架
- [Lucide Icons](https://lucide.dev/) - 图标库
- [Node.js](https://nodejs.org/) - 后端运行环境
- [OpenSSL 3.0+](https://www.openssl.org/) - 证书生成工具，包含 SM2/SM3 国密算法支持

## 环境要求

- Node.js 22+
- OpenSSL 3.0+（SM2 证书生成需要）

## 本地开发

1. 安装依赖:
```bash
npm install
```

2. 按需复制环境变量示例:

```bash
cp .env.example .env
```

3. 运行开发服务器:

```bash
npm run dev
```

4. 访问 `http://localhost:3000`

开发服务器默认仅监听 `127.0.0.1`，DevTools 默认关闭。受控网络确需远程访问时，可显式运行 `npm run dev -- --host 0.0.0.0`。

## 构建生产版本

```bash
npm run build
```

回归验证需要本机安装 OpenSSL；测试使用独立临时目录，不会修改项目的 `data`：

```bash
npm test
npm run build
npm run test:integration
```

回归覆盖证书扩展与导入续期、配置及会话保护、解析和请求格式；集成测试验证生产构建的登录、证书生成与管理页 SSR。GitHub Actions 在推送主分支和 Pull Request 时执行这些检查。

## 配置

显式启用 `ENABLE_SETTINGS=true` 后，可以在系统设置页面配置 OpenSSL 工具路径:

- OpenSSL 路径: 系统默认路径或自定义路径
- 管理员账号: 可选配置。未配置账号时保持免登录；配置后访问页面和 API 需要登录。

配置文件位于 `data/config.json`:

```json
{
  "opensslPath": "openssl",
  "auth": {
    "username": "admin",
    "passwordHash": "...",
    "passwordSalt": "...",
    "passwordUpdatedAt": "2026-05-02T00:00:00.000Z"
  },
  "sessionSecret": "..."
}
```

也可以使用环境变量覆盖配置文件:

```bash
OPENSSL_PATH=/usr/bin/openssl
ENABLE_SETTINGS=false
ADMIN_USERNAME=admin
ADMIN_PASSWORD=change-me
SESSION_SECRET=replace-with-a-long-random-secret
AUTH_COOKIE_SECURE=false
HOST=0.0.0.0
PORT=3000
BIND_ADDRESS=127.0.0.1
HOST_PORT=3000
```

配置优先级:

- OpenSSL 路径: `OPENSSL_PATH` 环境变量 > `data/config.json` 中的 `opensslPath` > 默认 `openssl`
- 管理员账号: 同时设置 `ADMIN_USERNAME` 和 `ADMIN_PASSWORD` 时使用环境变量账号；否则使用 `data/config.json` 中的本地账号；两者都没有时不启用登录
- `SESSION_SECRET` 用于签名登录 Cookie；未配置时系统会自动生成并保存到 `data/config.json`
- `ENABLE_SETTINGS=true` 才会显示系统设置页，也才可以在页面中创建、修改或删除本地管理员账号
- 通过 HTTPS 访问时（包括由反向代理提供 HTTPS），设置 `AUTH_COOKIE_SECURE=true`；本地 HTTP 使用 `false`
- 修改本地密码会立即撤销旧会话；修改环境变量账号或密码并重启应用后，旧会话也会失效。本次安全升级后需要重新登录
- 已有 `data/config.json` 损坏或无法读取时，应用会停止启动并保留原文件。请从可信备份恢复或修复配置；不要删除配置来绕过错误，以免丢失本地登录设置

此前版本生成的普通证书可能缺失所选的 SAN、密钥用途等扩展。升级后，请检查在用证书的实际内容，对受影响证书按需要的域名和用途重新签发并部署。

> 生产或共享网络环境必须设置 `ADMIN_USERNAME`、`ADMIN_PASSWORD` 和 `SESSION_SECRET`。如需从页面修改配置，再显式设置 `ENABLE_SETTINGS=true`。

SM2 国密证书生成要求 OpenSSL 3.0+。

## Docker 部署

构建镜像:

```bash
docker build -t cert-generator-v2 .
```

运行容器:

```bash
docker run -d --name cert-generator-v2 \
  -p 127.0.0.1:3000:3000 \
  -e ENABLE_SETTINGS=false \
  -e OPENSSL_PATH=openssl \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD=change-me \
  -e SESSION_SECRET=replace-with-a-long-random-secret \
  -v cert-generator-data:/app/data \
  cert-generator-v2
```

使用 Docker Compose:

```bash
cp .env.example .env
```

编辑 `.env`，按部署环境设置管理员账号、密码、会话密钥及 HTTPS Cookie 选项，然后启动:

```bash
docker compose up -d
```

Compose 默认只监听 `127.0.0.1:3000`，关闭设置页，并将 `/app/data` 持久化到项目的 `cert-generator-data` 命名卷。新卷会继承镜像中数据目录的权限，容器以 `node` 用户运行时可以写入。如需对外开放，请在 `.env` 中显式设置 `BIND_ADDRESS=0.0.0.0`，并先配置管理员账号和会话密钥。现有 `.env` 中的端口、绑定地址和设置页选项会继续覆盖默认值。

上面的 `docker run` 示例使用独立的 `cert-generator-data` 卷；Compose 通常使用带项目名前缀的卷，两者不会自动共享数据。请保持 Compose 项目名称和部署目录稳定，避免切换到新的空卷。

### 从未挂载数据卷的旧容器升级

旧版 Compose 将数据保存在容器内。**第一次使用新版 Compose 重建容器前，必须停止旧容器并备份 `/app/data`。不要先执行 `docker compose down`、`docker rm` 或 `up` 重建，否则可能永久丢失原根 CA 私钥。**

以下命令在原项目目录、同一个 shell 中执行；若修改过容器名，请替换 `cert-generator-v2`。备份目录创建在项目目录之外，保留至迁移验证完成并另行备份之后。

1. 停止原容器，创建仅当前用户可访问的备份目录，并复制数据:

```bash
docker compose stop cert-generator
backup_dir="$(mktemp -d "$PWD/../cert-generator-data-backup.XXXXXX")"
docker cp cert-generator-v2:/app/data/. "$backup_dir/"
```

2. 确认复制成功，并检查备份包含原有证书、根 CA 私钥及配置文件（如原来存在）。在备份成功前保留原容器。然后更新项目代码，并构建新版镜像:

```bash
docker compose build cert-generator
```

3. 将备份复制到新版 Compose 使用的数据卷。命令会拒绝向已有文件或符号链接的卷写入，避免覆盖已有数据；如果被拒绝，请先检查目标卷及备份，不要清空卷后强行继续:

```bash
docker compose run --rm --no-deps --user root \
  -v "$backup_dir:/backup:ro" --entrypoint sh cert-generator -ec '
  if [ -n "$(find /app/data -mindepth 1 ! -type d -print -quit)" ]; then
    echo "目标数据卷已有数据，停止迁移；请检查目标卷和备份。" >&2
    exit 1
  fi
  cp -a /backup/. /app/data/
  chown -R node:node /app/data
  chmod 700 /app/data
'
```

4. 仅在迁移命令成功后启动服务，并检查原证书、根证书和登录配置均可使用:

```bash
docker compose up -d
```

## 数据持久化

- 本地运行: 数据位于项目的 `./data` 目录。
- Docker Compose: 数据位于挂载到 `/app/data` 的命名卷，通常名为 `<项目名>_cert-generator-data`。普通容器重建和 `docker compose down` 会保留该卷；`docker compose down -v` 或删除数据卷会删除数据。
- 自定义 bind mount: 需要确保宿主机目录可由镜像内的 `node` 用户写入；镜像内的目录权限不会自动修复宿主机挂载目录的权限。

数据包含证书、根 CA 私钥、PKCS#12 文件和登录配置，请勿提交或公开发布。定期备份完整数据目录或数据卷；备份时停止服务，保留目录结构并限制访问权限。

## 贡献

欢迎提交 issue 和 pull request。提交前请先运行:

```bash
npm run build
```

更多约定见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 安全

证书私钥和 `data/config.json` 都属于敏感数据。漏洞反馈和部署建议见 [SECURITY.md](SECURITY.md)。

## 许可证

MIT，见 [LICENSE](LICENSE)。
