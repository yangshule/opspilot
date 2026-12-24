# AI Agent 开发规范与行为约束 (AGENTS.md)

> 本文件是面向 AI Coding Agent 的精简入口。完整的项目规则、实施计划与架构真相源由 `rule-anchor` 统一维护，请参阅：
> - 核心规则与非目标：[.rule-anchor/RULES.md](./.rule-anchor/RULES.md)
> - 当前阶段与任务清单：[.rule-anchor/PLAN.md](./.rule-anchor/PLAN.md)
> - 目录结构、模块职责与技术决策：[.rule-anchor/ARCHITECTURE.md](./.rule-anchor/ARCHITECTURE.md)
> - 锚点配置：[.rule-anchor/config.json](./.rule-anchor/config.json)

---

## 1. 核心红线 (Forbidden Actions)

- [PROHIBITED] **严禁在宿主机直接执行破坏性命令**：严禁执行 `rm -rf`、`kill -9`、`reboot`、`iptables`、`fdisk` 等破坏性指令；状态变更命令必须经 `go-core/pkg/guardrail` AST 审计并在 `go-core/pkg/sandbox` 沙箱执行。
- [PROHIBITED] **严禁绕过安全审计层**：Python 端严禁使用 `os.system()` 或裸 `subprocess.Popen` 执行未审计 Shell 命令。
- [PROHIBITED] **拒绝无依据推断 (Evidence-Grounded)**：诊断结论必须引用真实指标（Metric）、日志片段（Log Snippet）或状态码，自愈方案必须附带配对回滚原语。
- [PROHIBITED] **敏感信息严禁明文外传**：发往外部 LLM 或 Tracing 的日志/配置必须先经 `pkg/sanitizer` 或 `agent.security.http_policy.sanitize_diagnostic_text()` 清洗，禁止硬编码字面量替换脱敏。
- [PROHIBITED] **严禁硬编码 CORS 通配符与单体膨胀**：HTTP/SSE 端点统一使用 `apply_cors_headers()`（`OPSPILOT_CORS_ORIGINS` 白名单），禁止硬编码 `Access-Control-Allow-Origin: *`；Web 与工作流业务模块单文件上限 800 行。
- [PROHIBITED] **严禁使用 Unicode Emoji (Zero-Emoji Gate)**：代码、注释、Markdown 与 Commit 均受 CI 门禁校验。

---

## 2. 核心技术栈

- **Go 1.22+ (`go-core/`)**：`mvdan.cc/sh/v3/syntax`（Shell AST 审计）、`pkg/sanitizer`、`pkg/sandbox`、`cmd/ops-daemon`（`:50051` HTTP JSON 服务）
- **Python 3.11+ (`py-brain/`)**：`langgraph`、`pydantic`、`httpx`、`paramiko`、`asyncio`
- **Frontend (`frontend/`)**：Vue 3 + Vite 6 + TypeScript + Element Plus + Pinia + Chart.js
- **通信契约 (`proto/`)**：`proto/ops_service.proto` (`proto3`)

---

## 3. 任务执行顺序

1. 先查阅 [.rule-anchor/RULES.md](./.rule-anchor/RULES.md)、[.rule-anchor/ARCHITECTURE.md](./.rule-anchor/ARCHITECTURE.md) 与 [.rule-anchor/PLAN.md](./.rule-anchor/PLAN.md)。
2. 跨语言接口变更优先基于 `proto/ops_service.proto` 同步双端契约。
3. 变更完成后运行对应测试（`go test -race ./...`、`pytest py-brain/tests`、`py-brain/benchmark/` 或 `frontend` 构建），并同步更新 `ARCHITECTURE.md` 与 `PLAN.md`。
