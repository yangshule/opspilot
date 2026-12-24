# OpsPilot Project Plan

## Phase 1: Core Platform & Enterprise Modules (Completed)
- [x] 定义跨语言通信契约 (`proto/ops_service.proto`) 与 Go 安全底座 (`go-core/cmd/ops-daemon`, `pkg/{guardrail,sandbox,sanitizer}`)
- [x] 实现 LangGraph 多智能体诊断流水线、Prometheus/Log 工具集与 Runbook RAG 检索 (`py-brain/agent/`, `py-brain/rag/`)
- [x] 落地 5 大 Docker 混沌故障靶场与自动化 Benchmark 评测套件 (`docker/chaos-scenarios/`, `py-brain/benchmark/`)
- [x] 接入多模态可观测性客户端、原生 Grafana 预配与 W3C TraceContext OTel 分布式追踪 (`py-brain/agent/observability/`)
- [x] 实现 HITL 人机协同审批网关、爆炸半径评估、双人会签、P0 破窗与 CAS 防 ABA 流转 (`py-brain/agent/approval/`)
- [x] 完成 Kubernetes CRD/Operator 控制器与多集群联邦 Quorum/Fencing 调度 (`k8s/crd/`, `k8s/operator/`, `k8s/federation/`)
- [x] 实现 SRE 领域微调数据集生成、CoT 蒸馏与端侧离线推理引擎 (`py-brain/finetune/`)
- [x] 交付企业级 Module 16-21：RBAC 鉴权 (`agent/auth/`)、受控终端 (`agent/terminal/`)、安全画像与 7 天半衰期信用分 (`agent/security/`)、Drain 日志中心 (`agent/logging/`)、微服务拓扑治理 (`agent/services/`)
- [x] 交付 Linux SSH 主机接入模块 (`py-brain/agent/hosts/`)、SOP 预案手动录入/批量导入 (JSON/Markdown) 与 Copilot 文件上传脱敏诊断
- [x] 重构 Vue 3 + 1Panel 前端侧边栏为【观测感知】【智能诊断】【知识演练】【安全执行】4 分组共 11 个视图 (`frontend/`)

## Phase 2: Governance, Contract Alignment & Hardening (Completed)
- [x] 对齐 CI (`.github/workflows/ci-pipeline.yml`)：补 `./pkg/guardrail/...` 测试、Dockerfile 目标与 `OPSPILOT_CHAOS_MODE=local` 仿真开关
- [x] 对齐 `proto/ops_service.proto` 与 `ops-daemon` / `agent/client.py` 的 gRPC/HTTP 契约说明
- [x] 完善前端跨视图联动（大盘->Copilot、日志->SOP、Copilot->SOP、SOP->终端），收敛 `py-brain/web/static/`
- [x] 运行全量回归（`go test -race ./...`、`pytest py-brain/tests`、`frontend` 构建与 Zero-Emoji）
- [x] 新增 README 实机演示截图 (`docs/screenshots/`) 并修复 `approvals/index.vue` 中 `blast_radius` 空值保护

## Phase 3: CI/CD Hardening & Deployment Automation (Completed)
- [x] 扩展 CI (`.github/workflows/ci-pipeline.yml`) 覆盖 `frontend` 类型检查/构建 (`vue-tsc --noEmit && vite build`) 与全源码 Zero-Emoji 门禁 (`.go/.py/.ts/.vue/.proto/.md/.yml/.yaml`，已清理存量 `86` 处命中)
- [x] 新增 `frontend/Dockerfile`、`frontend/nginx.conf` 与根目录 `docker-compose.yml`（含 `OPS_DAEMON_URL` 容器通信配置），支持一键拉起 `go-core` + `py-brain` + `frontend` 完整平台
- [x] 补充 `go-core/cmd/ops-daemon/main_test.go` HTTP 契约单测，并显式检查 `w.Write` / `json.NewEncoder(w).Encode` 返回 `error`

> Phase 2 验证基线（提交 `1bc4eea`）：`go test ./...` 通过、`py-brain` `270` tests 通过（`OPSPILOT_CHAOS_MODE=local`）、`frontend` `vue-tsc --noEmit && vite build` 通过（`7.90s`）、`.md` Zero-Emoji `0` 命中。
> Phase 3 验证基线（提交 `a6806c0`）：全源码 Zero-Emoji `0` 命中、`go test -v ./cmd/ops-daemon/...` 与 `go test ./...` 全绿、`frontend` 构建通过（`6.98s`）、`docker-compose.yml` 与 `ci-pipeline.yml` YAML 校验通过、`test_chaos_scenarios` (6/6) 与 `test_web_server_phase1/phase2` 通过；GitHub Actions Run `51499120409` 双 Job 均已 `success`。

## Phase 4: Code Quality & Security Hardening (Completed)
- [x] 新增 `py-brain/agent/security/http_policy.py`（`OPSPILOT_CORS_ORIGINS` 白名单 CORS 与统一正则脱敏），移除 `server.py` 与 `agent/approval/web_server.py` 全部硬编码 `Access-Control-Allow-Origin: *` 及字面量脱敏替换
- [x] 拆分 `py-brain/web/server.py`（2,278 行 -> `server.py` 精简路由器 + `state.py` + `sandbox_ops.py` + `routes/{observability,diagnosis,security_ops}.py`，单文件均 `<= 690` 行）
- [x] 拆分 `py-brain/agent/workflows/diagnostics.py`（1,688 行 -> `state.py` + `{triage,planning,execution,replan}_nodes.py` + `diagnostics.py` 编排器，单文件均 `<= 430` 行）
- [x] 新增 `py-brain/tests/test_http_policy.py` 固化 CORS/脱敏/无通配符/800 行上限单测，更新 `.rule-anchor/RULES.md` 与 `AGENTS.md`

> Phase 4 验证基线（提交 `8283b2d`）：`py-brain` `275` tests 全部通过（`215.593s`），`test_http_policy` (5/5)、`test_chaos_dashboard_phase4`、`test_copilot_engine`、`test_web_server_phase1/phase2` 全绿，`go test ./...` 全绿，全源码 Zero-Emoji `0` 命中，`web/` 与 `agent/workflows/` 全部单文件 `<= 687` 行；GitHub Actions Run `51504685634` 执行中（`Code Quality & AST Security Gate` `in_progress`）。

## Phase 5: Production Approval Center & Chaos Lab Polish (Completed)
- [x] 新增 `py-brain/agent/approval/production_bridge.py` 与 `py-brain/web/routes/webhooks.py`：接入 Prometheus Alertmanager v4（`firing` 去重建单匹配 SOP、`resolved` 自动关单）、ITSM/CI-CD 变更单（强制配对回滚与 AST 校验）、`OPSPILOT_WEBHOOK_SECRET` HMAC-SHA256 验签、飞书/钉钉/Slack/Generic 出站回调与 `OPSPILOT_APPROVAL_PERSIST=1` 快照持久化
- [x] 全来源标注 `source_type` / `environment` / `source_ref` / `external_id`；`run_web.py` 默认不再预置演示工单（须显式传 `--demo` 或 `OPSPILOT_DEMO_SEED=1`）；Copilot 与服务治理支持提交生产审批单
- [x] 升级 `frontend/src/views/approvals/`（来源筛选、来源/环境/回调徽章、`ChangeRequestModal.vue`、Webhook 接入指南）并完成 `chaos/index.vue` Linux VM 实验室两行语义表单排版重构
- [x] 新增 `py-brain/tests/test_production_approval_bridge.py` 覆盖 Alertmanager/CR/HMAC/出站格式化/持久化单测
