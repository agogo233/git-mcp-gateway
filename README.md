# git-mcp-gateway

团队共享的 git MCP 服务：Agent（LLM）通过 MCP 工具在**挂载的真实工作区**上执行 **git 全功能操作**，而 **SSH 私钥永不离开网关进程**，AI 读不到密钥。

```
 opencode 容器（/workspace = 宿主机挂载的真实工作区）
        │  MCP: http://git-mcp-gateway:8443/mcp   (Bearer: 单一 mcp token)
        ▼
  git-mcp-gateway（本仓库，独立 compose）
    ├─ /mcp    Agent 工具面（单一 MCP token 认证）
    ├─ /admin  Web 管理台（admin token，同端口）：账号与密钥、工作区
    ├─ 账号模型：account → 提交身份 + 加密私钥（调用时用 account 名选择）
    ├─ 审计日志 + 输出脱敏 + run_git 白名单
    ├─ 私钥：磁盘只存加密 blob，运行时解密进内存 ssh-agent（UNIX socket）
    └─ 直跑 git：在挂载工作区里直接 exec git，密钥经 agent socket 注入
        │ git push（用所选账号的真人密钥 + 该账号的 git 身份签名）
        ▼
   GitHub（github.com，账号级 SSH key 验签）
```

## 核心安全模型

1. **密钥零暴露**：账号私钥以 NaCl secretbox 加密落盘（主密钥在 `GIT_MCP_MASTER_KEY` 环境变量），运行时解密进网关进程内存中的 `ssh-agent`，经 UNIX socket 交给 `git` 子进程。明文密钥不落盘、不进 AI 上下文，用完即弃并置零。
2. **账号模型**：每个 GitHub 账号 = 提交身份（`display_name`/`email`，注入 `GIT_AUTHOR/COMMITTER`）+ 一把加密私钥。AI 在每次调用里用 `account` 指明用哪个账号（必填，缺失即报错），提交与推送归属对应真人账号。
3. **不登记仓库、不限仓库**：仓库以**挂载根目录下的相对路径**定位（如 `acme/repo`），不查登记表、不因登记重复下载。唯一联网下载动作是显式 `git_clone`。
4. **主机校验**：克隆/改远程/子模块的 URL 一律解析后校验 host == 配置的 `github_host`（默认 `github.com`），仿冒域名（`evil-github.com`）与 `ext::`、绝对路径、`..` 全部拒绝。
5. **会话绑定身份**：MCP 会话（`Mcp-Session-Id`）与认证操作者绑定，复用他人 sid 会被 403 拒绝并审计。
6. **高危拦截**：`push --force`（含 `+`/`: ` refspec）、`reset --hard`、`commit --amend`、`git config`、`git remote *` 写子命令（改远程走 `git_set_remote` 且校验主机）、submodule 任意命令等一律拒绝；`git_submodule_update` 前校验 `.gitmodules`。
7. **输出脱敏**：所有返回给 Agent 的内容经过 token/私钥/JWT/URL 凭据正则清洗。
8. **全量审计**：认证、越权拒绝、会话生命周期、每次 git 执行（含账号、完整命令）、管理台操作均落 JSONL 审计日志。
9. **持久工作区 + 仓库互斥锁**：工作区目录长期保留（不自动回收），同一仓库同一时刻只允许一个会话操作（工具编排全程持锁，管理台可强制解锁）。

## 目录结构

```
main.go                     入口（含 keytool 子命令）
internal/config             配置加载/校验/热更新（accounts + server）
internal/auth                单一 MCP token + admin token 认证（bcrypt + 限流）
internal/audit              JSONL 审计日志
internal/sanitize           输出脱敏
internal/creds             私钥加密存取 + 内存 agent 池（按账号）
internal/repo              工作区路径解析、主机校验、origin 管理、互斥锁
internal/gittools           URL 解析、run_git 白名单与参数校验
internal/mcpapi            MCP Streamable HTTP + 工具编排 + 直跑 git 执行层
internal/admin             Web 管理台（账号与密钥 / 工作区，go:embed 静态页）
docker/Dockerfile.gateway   单镜像（git+ssh+known_hosts，多阶段，非 root）
deploy/docker-compose.yml   独立部署（external 接入 opencode-net）
.github/workflows/          CI（测试+镜像 smoke）与 Docker 发布（GHCR）
config/*.example.yaml       配置样例（真实配置不进 git）
```

## 首次部署

### 0. 前提

- 服务器已安装 Docker + Compose；OpenCodeUI 已启动（创建了 `opencode-net` 网络）
- 宿主机目录：`$KEYS_DIR`（如 `/var/lib/git-mcp/keys`）、`/run/git-mcp`、`/var/log/git-mcp`、持久工作区根目录（如 `/srv/workspaces`），均归 uid 1000（`chown -R 1000:1000 ...`）
- 宿主机 swap 已禁用、core dump 已关闭

### 1. 生成主密钥与配置

```bash
cp .env.example .env && chmod 600 .env
echo "GIT_MCP_MASTER_KEY=$(openssl rand -base64 32)" >> .env   # 主密钥务必离线另存一份
# 复制 config/*.example.yaml 为 config/*.yaml 并按注释填写
```

### 2. 构建并启动

```bash
docker compose -f deploy/docker-compose.yml up -d --build
curl http://127.0.0.1:8443/healthz
```

### 3. 配置账号与密钥

打开管理台 `http://<服务器>:8443/admin/`，用 admin token 登录（首个 admin token 哈希写进 `config/accounts.yaml` 的 `admin_token_hash`）：

- 「账号与密钥」页创建两个账号（如 `work` / `personal`）：粘贴你自己的 GitHub 账号 SSH 私钥导入，或留空让网关生成新密钥对（页面返回**公钥**，登记到对应 GitHub 账号；私钥已自动加密入库）
- 「概览」页可轮换 MCP / 管理台 token（明文只显示一次）
- 「工作区」页列出挂载根下各仓库与 origin，可**设置/新增 origin**（校验主机）、修复残留锁文件、重置工作区、强制解锁

纯 CLI 亦可：

```bash
docker exec git-mcp-gateway git-mcp-gateway keytool hash -t <token>
docker exec git-mcp-gateway git-mcp-gateway keytool gen-account-key -name work -pub /tmp/work.pub -o /keys/work.age
docker exec git-mcp-gateway git-mcp-gateway keytool encrypt -i <你的私钥> -o /keys/personal.age
```

### 4. OpenCodeUI 接入

在 opencode 的 MCP 配置中加入：

```json
{ "mcpServers": { "git": {
    "type": "http",
    "url": "http://git-mcp-gateway:8443/mcp",
    "headers": { "Authorization": "Bearer <mcp token>" }
} } }
```

Agent 可用工具（均带 `repo` + `account` 参数）：`git_clone / git_set_remote / git_status / git_diff / git_log / git_branch_list / git_fetch / git_pull / git_add / git_commit / git_push / git_create_branch / git_checkout / git_stash_push / git_stash_pop / git_submodule_update / run_git`。

## 验收清单

- [ ] `git_clone` 克隆到挂载根内成功；克隆 URL 用非 github.com 主机 → 拒绝且有审计
- [ ] `git_push` 用 `work` 账号 → 提交身份/密钥为 work；用 `personal` → 为 personal；不传 `account` → 明确报错
- [ ] `git_set_remote`（MCP 与管理台）改 origin 成功；指向外域主机 → 拒绝
- [ ] `run_git` 传 `push --force` / `reset --hard` / `remote set-url` / `stash clear` / `checkout -- .` → 被拒
- [ ] 同仓库并发第二个会话 → 被互斥锁拒绝；管理台可强制解锁
- [ ] 审计日志可见每次操作归因到 操作者×仓库×账号×完整命令

## 回滚

任何阶段 `docker compose -f deploy/docker-compose.yml down` + 移除 opencode 里的 MCP 配置即恢复原状；密钥随时可在 GitHub 侧删除、服务器侧删除 `.age` 文件并在管理台移除账号。镜像可用 GHCR 的 `sha-xxxxxxx` tag 精确回退。

## 已知边界（设计取舍）

- **直跑 git、信任前提**：git 在网关进程（容器内 uid 1000）里直接执行，依赖“内网可信用户 + 挂载真实目录”前提；不再用一次性会话容器做隔离与资源限额，也不再挂载 docker.sock。
- **出站默认直连**：网关可直连 github.com；如需出站白名单，在网络层（防火墙/代理）限制，超出本次范围。
- **密钥不过期**：账号密钥长期有效，靠审计与“删除账号即删密钥文件”兜底；后续可切短时证书。
- 内网明文传输：gateway 端口默认只绑宿主机 `127.0.0.1`，容器间走 opencode-net 直连，上 TLS 只需在反代层加。
- 认证限流：失败按令牌维度计数（20 次/10 分钟），并设每 IP 200 次/10 分钟兜底防洪泛——共享出口 IP 下可能临时全拒。
