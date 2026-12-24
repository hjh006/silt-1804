# Silt 1.3 · 验收索引

仅使用合成数据。先执行 README 的安装步骤。下表中 L 为 `python3 -B verify.py`，P 为 `python3 -B verify_pg.py --pg-bin "$PG_BIN" --valkey-bin "$VALKEY_BIN"`。两者均含 SDK 和单独的 SQLite 进程测试；P 另跑 PostgreSQL 16 与 Valkey 原生进程。`-m` 前统一加 `python3 -B`。

|要求|输入与命令|预期 → 本次实测|证据|局限|
|---|---|---|---|---|
|1 可运行源码与启动|`-m tests.entry`、README、`compose.yaml`|健康 200、未认证 401、16 路径 → 一致|E、C|仅本地通过。托管链接、容器冷启待独立核验|
|2 安全写读与换钥|L、P 的 `run` 和 `tests/probe.py`|令牌随机、直查表无被测明文、换钥仍可读旧记录 → 通过，新旧两版重启可读|L、P|业务元数据可见。未查物理介质和备份|
|3 脱敏与误报|`-m tests.field_report`。空格、连字符、混合地址及外文姓名|≥200 行，手机、证件召回 100%，姓名、地址 ≥95% → 350 行，依次 100%、100%、99.45%、100%。误报 1 处、漏报 1 处|L、[分母与误差](MASKS.md)|回归与歧义探针。不可外推未知文本|
|4 拒绝也留痕|L、P 和 `-m tests.logs`|无权、缺理由、全空白均失败并记录 → 403、422、422，对应 DENIED、INPUT、INPUT|L、P|未采集外部接入层|
|5 审计定位|`-m shield.audit --change-row 4`、`-m tests.resilience`|定位首个不一致 → 第 4 行。主流程逐行 158/158，另测 7×9 个单元、7 次删除均定位|A、L、P|假定对照头可信。无独立可信检查点，不能证明恢复后没有漏记|
|6 过期与撤回|L、P 的模拟时钟及撤回重启|到期清理、撤回当次删除、有记录 → 24 小时内、2/30/90 天及撤回通过。二次重启仍拒读|L、P|不覆盖停机、备份销毁和下游副本|
|7 跨域授权|L、P 和 `-m tests.domains`|五角色各异城、异站均拒 → 10/10。另测双向签发域、对象和时限，115 请求中 68 拒绝，各有一条对应审计|L、P|双安全域用独立库，未证明共享库租户隔离|
|8 依赖与防御自查|`check_dependencies.py --pg`、[控制项与修复](REVIEW.md)|排查未处置高危 → 快照 20 包、活跃公告 ID 0，六项具体异常复测通过|D、L、P|部分覆盖。镜像、系统和当前公告待核。许可单列|
|9 一条命令复验|L，另可跑 P|全套功能命令退出 0 → 两路均 0，13 项 SDK 单测通过，保留 7 条命令的记录|R、L、P|功能、许可和容器分开判定|

证据位于 `evidence/`，下列为 SHA-256 前 12 位。用根目录 `sha256sum -c SHA256SUMS` 比对完整值。耗时和环境可能变化，复跑以断言与退出码为准。

|代码|文件|摘要|代码|文件|摘要|
|---|---|---|---|---|---|
|E|entry.txt|569ed6221fa5|C|compose-static.txt|e66575c31f99|
|L|local.txt|13336ff0be87|P|postgres-valkey.txt|69720b6091cc|
|A|audit.txt|54fd40985ed9|D|dependencies.json|18b6064048f3|
|R|runs.json|bde7f2c9a26a|许可|strict.txt|774b3c2594de|

**单独判定**　`python3 -B license_report.py --strict` 实际退出 2。19/20，`typing-extensions 4.16.0` 使用 PSF-2.0，例外未获确认。Docker Compose 与托管 CI 没有实跑记录。收集运行证据后再按[交接手册](HANDOVER.md)签收。
