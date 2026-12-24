# OpsPilot Project Rules

<!-- ANCHOR:RULES -->
## Core Rules
- 严禁在宿主机直接执行破坏性命令（`rm -rf`、`kill -9`、`reboot`、`iptables`、`fdisk` 等），状态变更命令必须经 `go-core/pkg/guardrail` AST 审计并在 `go-core/pkg/sandbox` 沙箱执行。
- Python 端严禁使用 `os.system()` 或裸 `subprocess` 绕过 Go AST 安全审计层执行未审计 Shell 命令。
- 强制证据链锚定（Evidence-Grounded）：所有诊断与 RCA 结论必须绑定真实 Metric、Log Snippet 或状态码，自愈方案必须附带配对回滚原语（Paired Rollback）。
- 敏感信息严禁明文外传：发往外部 LLM、审计输出或 Tracing Span 的日志/配置必须先经 `pkg/sanitizer` 或脱敏层清洗，屏蔽真实 IP、密钥与凭据。
- 严格遵守 Zero-Emoji 门禁：代码、注释、Markdown 与 Commit 禁止包含 Unicode Emoji（CI 门禁校验）。
- 跨语言接口变更须先更新 `proto/ops_service.proto` 并同步双端契约；Go 代码显式检查 `error` 与 `context.Context`，Python 公开数据结构使用 `pydantic.BaseModel` 与完整类型注解。
- 增删改模块或完成里程碑后，同步更新 `.rule-anchor/ARCHITECTURE.md` 与 `PLAN.md`，并运行对应 `go test` / `pytest` / `benchmark` 验证。
- 单文件模块体量上限：业务代码文件（`py-brain/web/`、`py-brain/web/routes/`、`py-brain/agent/workflows/` 等）原则上不超过 800 行，新增路由或状态图节点必须按领域拆分至独立模块。
- Web 层禁止硬编码 CORS 通配符：所有 HTTP/SSE 端点统一调用 `agent.security.http_policy.apply_cors_headers()`，通过 `OPSPILOT_CORS_ORIGINS` 环境变量配置白名单，禁止直接写 `Access-Control-Allow-Origin: *`。
- 禁止硬编码字符串替换脱敏：诊断日志、SSE 推演样本与附件上下文必须统一调用 `agent.security.http_policy.sanitize_diagnostic_text()` 或 Go `pkg/sanitizer`，严禁使用字面量 `replace("10.x.x.x", ...)` 替代通用脱敏。
<!-- /ANCHOR:RULES -->

<!-- ANCHOR:NON-GOALS -->
## Non-Goals
- 不做无限制自主接管：所有写操作（Mutating actions）必须保留 Dry-run、爆炸半径评估或审批门禁开关。
- 不偏离 Docker / Kubernetes / Linux 主机运维主线，不引入未规划的重量级外部依赖或商业功能。
- 不在专注任务中顺手重构无关模块或修改 `grafana-10.2.0/` 等第三方静态运行时。
- 不得私自修改 `.rule-anchor/config.json` 或 `.rule-anchor/RULES.md` 以绕过检查。
<!-- /ANCHOR:NON-GOALS -->
