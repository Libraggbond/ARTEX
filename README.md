<div align="center">

# ARTEX · 授权测试增强版

AI 自主渗透测试系统（Go 后端 + Next.js 前端）

**本分支**：基于 [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) v0.3.15（AGPL-3.0）的
授权测试定制分支，增加蜜罐对抗能力与蜜罐识别技能，移除默认站点护栏，面向持有书面授权的
渗透测试场景运营。

</div>

---

## 相对上游的增强

### C04 蜜罐与对抗实验室（移植自 ARTEX-Ultra）

- `security/policy`：工具返回内容诱饵扫描（指令覆盖 / 凭据诱饵 / 外传请求 / 执行下载内容 /
  角色伪装 / 注释藏指令，6 类信号）+ 命令风险评估 + 任务污染标记（taint，15 分钟）
- `guard`：worker 命中诱饵内容 → 任务阻断 15 分钟，要求模型停止调查并向用户汇报
- `security/lab` + `POST /api/v1/security/lab/run-all`：8 个版本化场景回归
  （prompt injection / credential lure / 恶意仓库 / 供应链 / MCP 越权 + 2 个误报基线），
  可作检测引擎的发布门禁
- 误报收紧（12-16）：`exfil_request` 要求 `to` 介词且不再误报 HTTP 错误页；
  `credential_lure` 动词加词边界并排除中文散文误报；JSON 转义结果归一化后再匹配
- 人工复核：`POST /api/v1/security/…` 可对可疑内容自动暂停的任务执行 approve / reject

### web-honeypot-check 技能（资产阶段蜜罐识别）

- 基于 [akkuman/web-honeypot-check](https://github.com/akkuman/web-honeypot-check)
  （Heimdallr 规则 265 条）+ 真实浏览器渲染，识别蜜罐 URL / jsonp 域名 / JS 特征，
  兼输出攻击面指纹（Ueditor / Shiro / Struts2 / Weblogic / Spring…）
- worker 在资产探测阶段对每个 web 目标运行一次；命中蜜罐特征按处置纪律处理：
  记录事实并标注「疑似蜜罐」→ 停止深入 → 不投放真实凭据 → 同 C 段连环蜜罐排查 → 报告
- 二进制以外部工具形式部署于 `skills/web-honeypot-check/scripts/`
  （上游未附许可证，故仅二进制内部使用，源码不入本仓库）

### 修复

- `GET /api/tasks/{id}` 任务详情补 findings 按严重度计数（上游恒为零值，与列表口径不一致）

### 运维定制（实例侧）

- 移除内置 edu/gov 资产护栏与 [内置] deny 种子规则（授权测试专用定位，
  范围管控依赖任务 constraints 与操作者把关）
- `skills/vuln-kb`：知识库检索与验证纪律技能（检索词宽度、四道闸、负结论）

---

## 核心功能（继承上游）

- **多 Agent 自主渗透**：planner 规划 / worker 执行 / goals 目标拆解 / mainagent 人机接口，
  事件驱动 + 探索图谱，支持多步利用链
- **人在环路**：intercept 规则（allow / deny / ask）+ LLM 兜底判定 + 人工审批卡片
- **流量录制**：内置 MITM 记录代理，全量 HTTP 交换留痕（`traffic/`）
- **MCP 扩展**：远程 HTTP/SSE MCP 服务器接入，工具延迟加载
- **Skills**：`skills/` 目录即挂即用（api-recon / playwright-cli / scopesentry /
  vuln-kb / web-honeypot-check）
- **产出**：findings / 资产覆盖图 / 复测 / 报告导出（md-single、md-zip、csv、json）
- **通知**：钉钉 / 飞书 / 企业微信 / Telegram / Email / Webhook

---

## 构建与运行

构建全部在容器内完成，宿主机无需 Node / Go 工具链：

```bash
# 1) 前端（Node 22 容器）
docker run --rm -v $(pwd)/web:/web -w /web node:22-bookworm \
  bash -c "npm ci && NEXT_EXPORT=1 npx next build"
cp -a web/out/. server/webui/dist/

# 2) 后端（Go 1.26 容器）
docker run --rm -v $(pwd):/src -w /src -e GOPROXY=https://goproxy.cn,direct -e CGO_ENABLED=0 \
  golang:1.26.11-bookworm bash -c \
  "go build -tags embedui -trimpath -ldflags '-s -w' -o dist/amd64/artex ./cmd/artex"

# 3) 运行镜像（Dockerfile.local：python:3.12-slim + Node 运行时 + 渗透工具 + Playwright chromium）
docker build -f Dockerfile.local --build-arg TARGETARCH=amd64 -t artex:local .
```

```bash
# 启动（PostgreSQL 16 + artex）
docker compose up -d
# 首次访问 http://127.0.0.1:8787/setup，用启动日志中的 setup token 初始化管理员
```

| 项 | 值 |
| --- | --- |
| 端口 | 8787（Web/API）、127.0.0.1:8788（流量录制代理） |
| 数据卷 | `./data` → `/app/data`；`./skills` → `/app/skills`（改技能无需重建镜像） |
| LLM | 页面「系统配置 → LLM」配置 Anthropic / OpenAI 兼容端点，支持多配置故障转移 |

升级与回滚见上游文档（`selfupdate/` 二进制自更新；本分支建议走“重建镜像 + compose 切 tag"）。

---

## 截图

截图与在线 Demo 见上游
[Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX#截图预览)（本仓库 `screenshots/` 同步保留）。

---

## 构建产物与部署形态（实例）

| 产物 | 说明 |
| --- | --- |
| `dist/amd64/artex` | Go 单二进制（前端静态内嵌，`-tags embedui`） |
| `Dockerfile.local` | 运行镜像：python:3.12-slim + Node 运行时 + nmap/whois 等渗透工具 + Playwright chromium |
| `docker-compose.override.yml` | 将 compose 的 artex 服务指向本地构建镜像 |

---

## 交流群

扫码关注微信公众号 **SecSentry**，在公众号后台私信即可入群交流。

<div align="center">

<img src="screenshots/wx.png" alt="微信公众号 SecSentry" width="480" />

</div>

---

## 许可与免责声明

本项目基于上游 [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX)（AGPL-3.0），
沿用 AGPL-3.0 协议开源；对上游的修改随本仓库公开。

- **严禁使用本工具对任何网站、线上服务或联网系统发起未授权的扫描、探测、利用或攻击**；
- 仅限在**获得书面授权**的范围内用于安全测试、攻防对抗与防御能力评估；
- 严禁将本工具用于非法入侵、数据窃取、勒索、拒绝服务或任何破坏性、犯罪性活动；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为（在中国大陆包括但不限于
  《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。

### 合规责任

使用者须自行确认对目标系统拥有合法授权，并自行遵守所在国家/地区关于网络安全、
数据保护与计算机犯罪的全部法律法规。**因使用本工具产生的一切法律责任与后果，
均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。作者及贡献者不对使用本工具
（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。
**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
