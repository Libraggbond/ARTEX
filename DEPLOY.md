# ARTEX 部署说明（192.168.20.8）

## 访问

- 地址：http://192.168.20.8:8787
- 管理员账号：`ARTEX`
- 初始密码：`〈见本地密码管理，不入库〉`（请尽快在“系统配置 → 修改密码”里改掉）
- 首次使用需在“系统配置 → LLM”里填 API Key（Anthropic / OpenAI 兼容均可），否则引擎处于 idle

## 部署形态

| 项 | 值 |
| --- | --- |
| 源码 | https://github.com/Libraggbond/ARTEX （上游 Autumn-27/ARTEX，v0.3.15 备份） |
| 目录 | `/opt/artex` |
| 版本 | 0.3.15（`-X main.version=0.3.15`） |
| 应用镜像 | `artex:local`（本地源码编译，Dockerfile.local） |
| 数据库 | `postgres:16-alpine` 容器，数据在 docker volume `artex_pgdata` |
| 端口 | 8787 对外（Web/API）；8788 仅监听 127.0.0.1（流量录制代理） |
| 数据卷 | `./data` → `/app/data`；`./skills` → `/app/skills`（容器内被仓库 skills 覆盖） |

## 构建过程（工具全部走 Docker）

1. 源码解包到 `/opt/artex`
2. 前端（Node 22 容器）：
   ```bash
   docker run --rm -v /opt/artex/web:/web -w /web \
     -e HTTP_PROXY=http://192.168.6.78:7890 -e HTTPS_PROXY=http://192.168.6.78:7890 \
     node:22-bookworm bash -c "npm config set registry https://registry.npmmirror.com && npm ci && NEXT_EXPORT=1 npx next build"
   cp -a web/out/. server/webui/dist/          # 静态导出内嵌到后端
   ```
3. 后端（Go 1.26 容器）：
   ```bash
   docker run --rm -v /opt/artex:/src -w /src \
     -e GOPROXY=https://goproxy.cn,direct -e CGO_ENABLED=0 \
     golang:1.26.11-bookworm bash -c \
     "go build -tags embedui -trimpath -ldflags '-s -w -buildid= -X main.version=0.3.15' -o dist/amd64/artex ./cmd/artex"
   ```
4. 运行镜像：`Dockerfile.local`（基于 `python:3.12-slim-bookworm`，从 `node:22-bookworm` 拷贝 Node，
   apt 用阿里云源，Playwright/NPM 用 npmmirror），然后：
   ```bash
   cd /opt/artex && sudo docker compose build artex
   ```

> 说明：仓库自带 `docker-compose.yml` 指向已从 Docker Hub 下架的 `autumn27/artex` 镜像，
> 因此加了 `docker-compose.override.yml`，把 artex 服务替换为本地构建的 `artex:local`。

## 常用运维命令

```bash
cd /opt/artex
sudo docker compose ps                 # 状态
sudo docker compose logs -f artex      # 日志
sudo docker compose restart artex      # 重启应用
sudo docker compose down && sudo docker compose up -d   # 整体重建
```

开机自启：docker 服务已 enable，容器 `restart: unless-stopped`。

## 网络与代理

- 服务器默认出网受限：Docker Hub / GitHub 直连不稳定，已给 docker daemon 配代理
  `/etc/systemd/system/docker.service.d/proxy.conf` → `http://192.168.6.78:7890`
  （`NO_PROXY` 含 192.168.0.0/16、docker.1ms.run，内网与镜像站直连）
- `.env` 里 `POSTGRES_PASSWORD` 为随机生成；`ARTEX_LLM_PROXY` 可填代理（例：
  `http://192.168.6.78:7890`），用于容器访问外部 LLM API；也可在 UI 的 LLM 配置里填代理

## 变更记录

- 2026-12-05：完成源码编译部署（前端 Next 静态导出 + Go 内嵌单二进制），
  启动 PostgreSQL 16 + artex:local，初始化管理员密码，验证登录与 API 正常
