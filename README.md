# Silt · 可复验的字段保护样板

**1.3 合成演示。** [逐项验收和复现边界](docs/ACCEPTANCE.md)。[交接与故障处理](docs/HANDOVER.md)。容器配置仅静态验证，应用依赖中 typing-extensions 的 PSF-2.0 未匹配许可白名单，系统与容器层需另核。

本包只用合成数据，演示受控字段回填、审批、审计和数据生命周期。适合本地评审。禁止输入真实个人资料或生产密钥。服务不参与招聘决策，不连接外部模型，不提供真实账户签发或合规认证。

## 第一次运行

在项目根目录使用 Linux x86_64 和 Python 3.12，普通用户执行。下载依赖需要访问公开 PyPI，安装完成后的测试仅在本机运行。建议先在未改动的目录执行 `sha256sum -c SHA256SUMS`。

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python3 -m pip install --only-binary=:all: --require-hashes -r wheels.lock
python3 -m pip check
python3 -B verify.py
```

最后一句即全套本地测试。进程会启动回环 HTTP、临时 SQLite、测试身份和独立密钥，跑完即关闭并清理。最后显示 `PASS verification complete` 且退出码为 0 表示本套断言通过。请勿传入 `-O`。`wheels.lock` 对应 CPython 3.12、Linux glibc ≥2.28、x86_64 的已核验 wheel。`requirements*.txt` 列出逻辑依赖及版本。其他平台需要重新核对轮子和哈希。

**验证 PostgreSQL 与 Valkey**。本机须有 PostgreSQL 16 的 `postgres`、`pg_ctl`、`initdb` 及 Valkey 的 `valkey-server`。令 `PG_BIN` 指向数据库工具目录、`VALKEY_BIN` 指向服务器可执行文件。测试实跑版本为 PostgreSQL 16.2 与 Valkey 9.2.2，仅为隔离测试所用版本。使用非 root 账户。

```sh
python3 -B verify_pg.py --pg-bin "$PG_BIN" --valkey-bin "$VALKEY_BIN"
```

拥有两个本地服务工具时，还会自动停止并再次启动 API、PostgreSQL 和 Valkey，检查原生目录中的旧密文、审计头和删除结果。核对最后的 `PASS second API restart` 及退出码 0。该命令自建临时集群和独立口令，随机本地端口、测试后清理。不要手动设置测试进程的凭据变量或连接既有数据库。省略 `--valkey-bin` 可只测 PostgreSQL。缓存只接收不可逆告警标签，SQL 存告警事实。

## 评审入口

|要检查的行为|命令或文件|判据|
|---|---|---|
|查看 API 契约|`python3 -B serve.py` 后访问 `http://127.0.0.1:8134/api/v1/openapi.json`|16 个路径，与 `docs/openapi.json` 相同。Ctrl+C 结束本地临时实例|
|独立进程冒烟测试|`python3 -B -m tests.entry`|健康检查成功，缺少认证返回 401。仅限同 UID/GID 的 Linux 用户另测宿主机卷初始化|
|真实读写闭环|`verify.py` 中的 `run` 和 `evidence/postgres-valkey.txt`|有同意才写入，不同 token、旧版可读、越权及空理由被拒、双人审批、两次并发仅一次成功|
|核验 SDK|`python3 -B -m sdk.evaluate --detail` 和 `python3 -B -m tests.holdout`|分别评估 280 与 24 条合成样本。坐标和真值见 `evidence/spans.txt`，详细分母见 `sdk/README.md`|
|字段误报与漏报|`python3 -B -m tests.field_report`|348 条回归及另外两条歧义输入。五类的实际分母、误报和漏报见 [脱敏报告](docs/MASKS.md)|
|双域及日志|`python3 -B -m tests.domains` 和 `python3 -B -m tests.logs`|拒绝逐条记账，抽查错误响应、头部、审计和进程输出|
|轮换故障与恢复|`python3 -B -m tests.resilience`|回滚、并发、重启、隔离与旧副本边界|
|单行审计定位|`python3 -B -m shield.audit --change-row 4`|在内存副本更改第 4 行，报告 `first_invalid_row 4`|
|检查安装与公告快照|`python3 -B check_dependencies.py --pg`|20 个固定版本与既有快照一致。此命令离线，不查询最新公告|
|核对过程|`evidence/runs.json`|七个命令、起止 UTC、墙钟、环境、返回码、原始输出相对路径。可执行文件和工具路径采用解释器别名与占位变量|

**查看业务请求的方式**。测试程序从本地临时签发器取得两种独立 Bearer 身份，经 HTTP 完成所有私有接口请求。常驻服务没有公开签发端点。要检查具体行为，请运行 `verify.py`，或在其副本里更改合成输入。不要把临时签名、令牌或原文写入日志。

1. 申请人同意后，招聘角色用 `POST /api/v1/vault/tokenize` 提交 `{"type":"phone","value":"10000000167"}`，响应只含随机 `token`。同值两次独立写入产生不同令牌，记录更正时沿用原引用并撤销已有审批。
2. 读者向 `/api/v1/approvals` 提交 `token`、`reason` 与 `action`。另一个有权限的复核人向 `/api/v1/approvals/{gid}/approve` 核对同三项。批准限定申请人、用途、动作、所属业务记录和五分钟时效。查看用 `POST /api/v1/vault/detokenize` 及 `{"token":"<上一步令牌>","reason":"synthetic-only-review"}`。导出用不同授权。无权限、缺少理由和复用都拒绝，正常错误只返回 `code`、`message`。
3. `sdk.redact` 返回占位文本与仅服务端保存的令牌映射。`sdk.restore` 必须经授权回调解密。`sdk.mask` 只供显示。`shield/mock.py` 只收占位符列表，拒绝自由文本和非本地模型配置，无外发。
4. 同意可随时撤回。复制和查看请求经站长复核后仅本人可下载一次。已复核更正申请可通过更正接口的 `request_id` 关联并原子结案。资料变更使旧的查看和副本审核失效。七天为演示期限。删除立即清理并留下摘要记录。
5. 数据以同意时间起算。默认未录用标本 90 天、会话 30 天，管理员仅能收紧上限。未成年人提前 60 秒到期，读取即时失效，启动及每 30 秒清理一次。时钟推进和启动清理分别实测。停机期间不保证物理清除时间。仅模拟未录用分支。
6. `shield/events.py` 展示六种事件的事务发件箱、HMAC-SHA256、失败重试和本地接收。只做合成契约测试，未对接真实业务回调。

## 依赖许可核验

完整环境运行 `python3 -B license_report.py --strict`。本次实测返回非零 2，具体见 `evidence/strict.txt` 和 `evidence/licenses.json`。它与功能测试分别计结论。

## Compose 一键启动与重启验收

只允许在独立的 Linux x86_64 Docker 主机、新解压目录和无关联空卷中使用。要求运行标准 Docker Compose v2 或兼容的较新版本。测试使用端口 8134，测试期间不要向服务另发请求。以下为容器实机待验步骤。`docker compose up` 会自动构建、初始化和启动应用。下方演示用后台模式和健康等待，以便串行运行复核。

```sh
set -eu
export COMPOSE_PROJECT_NAME="silt-check-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
docker compose config --quiet
docker compose up --build -d --wait
docker compose ps
curl -fsS http://127.0.0.1:8134/api/v1/health
docker compose exec -T api python -B verify.py
docker compose exec -T api python -B -m tests.probe seed --isolated-compose
docker compose down
docker compose up -d --wait
curl -fsS http://127.0.0.1:8134/api/v1/health
docker compose exec -T api python -B -m tests.probe recover --isolated-compose
docker compose restart api
docker compose up -d --wait --no-deps api
curl -fsS http://127.0.0.1:8134/api/v1/health
docker compose exec -T api python -B -m tests.probe withdrawn --isolated-compose
docker compose down --volumes --remove-orphans
```

最后一句会删除**本次一次性演示项目**的卷。中途失败也只可对同一个专用项目执行清理，不得用于任何既有服务。`verify.py` 在独立 SQLite 临时目录中跑，`tests.probe` 才检查运行中的 API、受限的 PostgreSQL 角色、Valkey 认证、跨版本密文、审批与撤回。探针仅接受空白演示库，写入随机合成测试标识，在最后一步删掉本次标识。健康端点本身不能证明持久化。

已做 YAML 静态校验和三进程原生重启验证。没有 Docker 守护进程，容器命令未实跑。宿主只发布回环端口。镜像本身、容器网络、UID 10001、动态库及命名卷仍须在隔离环境复核。独立的权限检查与缓存认证不替代生产密钥托管、TLS 或安全审计。

详细证据和限制见 `docs/REVIEW.md`。文件清单与 SHA-256 见 `SHA256SUMS`，不含清单自身。

## 公开仓库手动冷启动验收

只适用于单独、公开、非 fork 的新仓库。没有运行记录前，容器验证保持待验。将审核过的 ZIP 内容原样置于仓库根目录，保留隐藏文件、路径大小写、空文件及 LF，不附 ZIP 本身或额外文件。先在干净副本逐文件核对。请勿在现有业务仓库运行。

1. 独立计算原始审核 ZIP 的 SHA-256，并核对默认分支实际提交的完整 40 位 SHA。Actions 中选择 **Silt public cold start** 的默认分支，手动填入 `archive_sha256` 和 `reviewed_commit`，均为小写十六进制。GitHub 自动生成的源码下载 ZIP 带目录前缀，不能用它的摘要代替原始归档。只在所有核对完成后触发一次。
2. 工作流只读检出该提交。`ci/prepare.py` 比较所填提交、事件 SHA 与实际 HEAD，只忽略根目录的 Git 元数据，核对 `SHA256SUMS` 及全部路径。它按名称排序、固定日期和普通文件模式重建无压缩 ZIP，必须与外部审核的归档逐字节散列一致，才解入新的临时目录并再次核对。请从可信渠道取得原始摘要，不能只信仓库自身的清单。
3. 使用标准 `ubuntu-24.04`，总超时 12 分钟。仅手动触发、首个运行编号的第一次尝试，跳过也可能消耗唯一编号；不自动重试。无需提供密钥，不上传制品。只使用平台默认只读检出凭据，检出后不持久化。测试标识和口令仅运行时生成。应用命令仅记录摘要。
4. 检查步骤摘要中的 ZIP 与清单哈希、固定提交、运行编号及尝试链接。对照实际作业结论、健康检查、保留卷重建、撤回后二次重启和清理。任何跳过、失败、取消、缺少记录均不能作为容器通过证据。平台可清理日志，另保存无敏感信息的验收摘要。镜像标签可能变化，固定源码不固定基础镜像。

[运行标识规则](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts) · [标准托管运行器计费范围](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
