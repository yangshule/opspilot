# OpsPilot Architecture & Expectations

## Goal
OpsPilot 是一款采用 **Go 安全审计与沙箱底座 + Python LangGraph 智能推演中枢 + Vue 3 (1Panel 风格) 控制台** 协同架构的企业级 AIOps 自愈平台。系统聚焦 Docker、Kubernetes 与 Linux 主机典型运维场景，实现“确定性安全准入 -> 证据驱动根因分析 -> 成对自愈/回滚规划 -> 审批与沙箱隔离执行 -> 闭环验证”的自动化闭环。

## Directory Structure
```text
d:\ai运维/
├── .rule-anchor/                  # rule-anchor 治理锚点 (config/RULES/PLAN/ARCHITECTURE)
├── .github/workflows/             # CI/CD 流水线 (ci-pipeline.yml: Go/Python/Frontend/Compose/Zero-Emoji)
├── docker-compose.yml             # 根目录一键编排 (go-core :50051 + py-brain :8888 + frontend :3000)
├── docs/screenshots/              # README 演示截图 (6 张核心界面)
├── proto/                         # 跨语言契约 (ops_service.proto)
├── go-core/                       # Go 1.22+ 安全守护进程与内核包
│   ├── Dockerfile                 # 多阶段构建镜像 (ops-daemon :50051)
│   ├── cmd/ops-daemon/            # :50051 HTTP JSON 守护服务入口 (main.go, main_test.go)
│   └── pkg/{guardrail,sandbox,sanitizer}/  # AST 审计、沙箱执行、会话级脱敏
├── py-brain/                      # Python 3.11+ 智能体推演与 Web 服务
│   ├── Dockerfile                 # Python Web/Agent 运行镜像 (:8888)
│   ├── agent/
│   │   ├── {client,llm_client,models}.py
│   │   ├── auth/                  # Module 16: JWT + 四级 RBAC 鉴权
│   │   ├── terminal/              # Module 17: 受控交互终端会话与 AST 门禁
│   │   ├── security/              # Module 18: 违规画像、信用分与统一 Web 安全策略 (http_policy.py)
│   │   ├── approval/              # Module 9/19: 爆炸半径、双人会签、破窗、审批网关与生产 Webhook 桥接 (production_bridge.py)
│   │   ├── logging/               # Module 20: Drain 日志聚类与审计流
│   │   ├── services/              # Module 21: 微服务 DAG 拓扑与生命周期治理
│   │   ├── observability/         # Module 8/13: Prometheus/Loki/OTel 追踪与 Mock Hub
│   │   ├── hosts/                 # Linux SSH 主机接入与遥测采集
│   │   ├── tools/                 # Prometheus 与 Drain 日志分析工具
│   │   └── workflows/             # LangGraph 诊断状态图 (diagnostics.py, state.py, *_nodes.py, host_inspector.py)
│   ├── rag/                       # SOP 预案检索、手动维护与 JSON/MD 导入
│   ├── benchmark/                 # 自动化基准评测 runner / evaluator / metrics
│   ├── finetune/                  # 领域微调数据集生成、CoT 蒸馏与离线小模型引擎
│   ├── web/                       # 模块化 Web API (server.py 路由器, state.py, sandbox_ops.py, routes/*, copilot_engine.py)
│   └── tests/                     # 自动化单测与全矩阵评测套件 (27 个测试文件)
├── frontend/                      # Vue 3 + Vite 6 + Element Plus + Pinia 前端
│   ├── Dockerfile                 # 多阶段构建镜像 (Node 20 构建 -> Nginx 托管 :80)
│   ├── nginx.conf                 # SPA 路由回退与 /api/ SSE 反向代理配置
│   └── src/views/                 # 11 个视图 (4 大分组，详见下表)
├── k8s/
│   ├── crd/                       # AIOpsRemediation CRD 与示例 CR
│   ├── operator/                  # 调和控制器、Webhook、Leader、RBAC、Alertmanager 适配
│   └── federation/                # 多集群注册、Quorum/Fencing 锁、流量切流与容灾协调
├── docker/
│   ├── chaos-scenarios/           # 5 大混沌故障靶场 (bad-config/oom/disk-full/pool/partition)
│   └── monitoring/                # Docker Compose 监控编排与 Grafana provisioning
├── prometheus/                    # alerting_rules.yml 告警规则
├── scripts/                       # 容灾回滚、Linux VM 配置与基准脚本
├── grafana-10.2.0/                # 第三方原生 Grafana 运行时（不纳入代码规范重构）
├── run_web.py                     # Web 控制台启动入口
├── demo.py                        # 跨模块交互式验证控制台入口
├── web_dashboard.py               # 独立标准库 Grafana 风格监控大盘
├── install_native_grafana.py      # 原生 Grafana 安装辅助脚本
├── AGENTS.md                      # AI Agent 精简红线入口（指向 .rule-anchor/）
└── README.md                      # 项目总览与快速启动指南
```

## Module Responsibilities
- **跨语言契约与 Go 内核 (`proto/`, `go-core/`)**：`proto/ops_service.proto` 为 `OpsSecurityService` 契约真相源（已对齐 `work_dir`、`blocked_by_audit`、`audit_reason`、`command_level`、`detected_commands` 与 `HealthCheck`）；`go-core/cmd/ops-daemon/main.go`（`routes()` + 显式 `Write`/`Encode` 错误检查，附 `main_test.go` HTTP 契约单测）与 `py-brain/agent/client.py`（支持 `OPS_DAEMON_URL` 环境变量覆盖）均通过 `:50051` HTTP JSON 映射 `POST /api/v1/execute`、`POST /api/v1/sanitize`、`POST /api/v1/desanitize`、`GET /healthz`。`pkg/guardrail` 基于 `mvdan.cc/sh/v3` 执行 Shell AST 审计；`pkg/sanitizer` 提供会话级可逆脱敏与还原（`SessionVault.lastAccess`/`ttl` 受 `vault.mu` 保护，性能单测通过 `race_enabled_test.go`/`race_disabled_test.go` 区分 `-race` 与非 race 预算）；`pkg/sandbox` 负责命令安全沙箱与 Dry-run 预演。
- **智能体核心与业务模块 (`py-brain/agent/`)**：`workflows/diagnostics.py` 编排 LangGraph 多 Agent 诊断状态机（含并行收集、仲裁、规划、审批门禁、回滚与两阶段自适应重规划）；`hosts/` 通过 Paramiko 管理真实 Linux 主机 SSH 接入与遥测；`auth/`、`terminal/`、`security/`、`approval/`、`logging/`、`services/` 分别承载 RBAC、受控终端、信用分画像、爆炸半径/双人会签/破窗、Drain 日志流与 DAG 微服务治理。
- **知识检索、评测与微调 (`py-brain/{rag,benchmark,finetune}/`)**：`rag/runbook_retriever.py` 维护 `rag/data/runbooks.json` 并支持混合检索、手动增删改与 JSON/Markdown 批量导入；`benchmark/` 配合 `docker/chaos-scenarios/` 执行双轨断言评测；`finetune/` 支持 Alpaca/ShareGPT/OpenAI_JSONL 数据导出、CoT 安全权重蒸馏与离线受限解码推理。
- **前端视图分组与静态托管 (`frontend/src/views/`、`py-brain/web/server.py`)**：
  - 观测感知：`dashboard`、`hosts`、`services`、`logs`（Drain 模板支持直达 `/runbooks?q=...` 与 `/copilot?service=...&q=...`）
  - 智能诊断：`copilot`（消费 `alertId`/`service`/`sop`/`q`，支持从工具卡与自愈卡跳转 `/runbooks?q=...`）、`workflow`
  - 知识演练：`runbooks`（消费 `q`/`sop`/`component` 筛选，直达 Copilot 与终端）、`chaos`（Linux VM 混沌实验室已重构为两行语义表单：`.vm-fields-grid` 等高参数网格 + `.vm-action-bar` 预设工具栏与 `activeIntensity` 激活态，已通过 `vue-tsc` 与 Vite 构建）
  - 安全执行：`approvals`（含来源筛选、`ChangeRequestModal.vue` 生产变更单、Webhook 接入指南、来源/环境/回调徽章与 `blast_radius` 空值保护）、`security`、`terminal`（消费 `route.query.cmd` 预填来自 SOP 的命令并提示确认）
  - 旧版 `py-brain/web/static/` 已移除（提交 `1bc4eea`），`server.py` 通过 `_serve_spa()` 统一托管 `frontend/dist`（含 `mimetypes`、`commonpath` 防穿越、非 `/api/` SPA fallback 及未构建提示页）。
- **云原生治理与混沌靶场 (`k8s/`, `docker/`, `prometheus/`)**：`k8s/operator/` 实现 `AIOpsRemediation` CRD 调和循环与防风暴/熔断/幂等保护；`k8s/federation/` 实现多集群法定人数防脑裂与金丝雀回切；`docker/chaos-scenarios/` 提供 5 大标准故障注入与验证脚本（支持 `OPSPILOT_CHAOS_MODE=local` 强制切换为确定性本地仿真模式，用于 CI 单测）。

## Constraints & Key Technical Decisions
- **Shell 安全审计选型（Go 1.22 + `mvdan.cc/sh/v3`）**：放弃容易被变量拼接、引号嵌套与管道逃逸绕过的正则表达式，选用 Go 官方云原生生态与强类型 POSIX AST 解析器，在语法树遍历层面阻断高危破坏命令并输出分级风险结果。
- **通信与数据模型规范**：跨模块数据采用 Pydantic `BaseModel` 强 Schema 校验；跨语言契约以 `proto/ops_service.proto` 为唯一真相源，与 `go-core/cmd/ops-daemon/main.go` 及 `py-brain/agent/client.py` 的 `:50051` HTTP JSON 端点字段一一对应。
- **LLM 推理策略（DeepSeek-V3 + 离线蒸馏兜底）**：默认接入 DeepSeek-V3，离线合规场景可切换本地蒸馏小模型；所有结论强制证据链锚定，禁止无依据推断。
- **并发一致性与安全风控**：审批流采用 `Version Epoch + SHA-256 Intent Fingerprint` CAS 乐观锁防 ABA；高危动作实行双人会签与 P0 破窗审计；操作员信用分采用 7 天半衰期时间衰减恢复，低于 60 分熔断操作权限，防高频空指令刷分。
- **自适应重规划与回滚红线**：所有自愈动作强制配对逆向回滚原语（Paired Rollback）；失败路径剪枝并严格限制最多两阶段重规划上限，回滚失败立即触发 P0 人工升级。
- **可观测性与多集群防脑裂**：全链路基于 W3C TraceContext (`traceparent`) 与 `contextvars` 异步透传 Span，且标签全量脱敏；多集群切换依赖 Quorum 仲裁与单调递增 Fencing Token，避免跨区脑裂与双写。
- **日志聚类算法**：采用 Drain 3.0 定深前缀树在线聚类（经验调优参数 `depth=4`、`st=0.5`），平衡叶子节点候选数与模板压缩比。
- **安全与门禁状态（Phase 4 基线 `8283b2d`）**：`py-brain/agent/security/http_policy.py` 统一承载 `OPSPILOT_CORS_ORIGINS` 白名单 CORS（`apply_cors_headers`）与诊断文本正则脱敏（`sanitize_diagnostic_text`），全仓库零硬编码 `Access-Control-Allow-Origin: *` 与字面量 IP/口令替换；拆分后 `web/server.py` `195` 行（路由均 `<= 687` 行）、`agent/workflows/diagnostics.py` `233` 行（节点均 `<= 427` 行），已由 `test_http_policy.py` 及 `275` 个 Python 单测验证通过。
