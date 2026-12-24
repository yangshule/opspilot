# OpsPilot - 企业级 AIOps 智能运维平台

OpsPilot 是一款基于 **Go 底层安全底座 + Python 智能推演大脑 + Vue 3 (1Panel 架构) 控制台** 的企业级云原生自动化运维与自愈平台，覆盖 Docker、Kubernetes 与 Linux 主机典型运维场景，实现“故障感知 -> 根因推断 -> 自愈与回滚规划 -> 安全审计与审批 -> 沙箱隔离执行 -> 闭环验证”的自动化闭环。

---

## 界面演示

以下截图均在本地演示模式下实机截取（不含真实凭据与内网主机地址）：

| 综合态势大盘 | 安全画像与 SOC 审计 |
| :---: | :---: |
| ![综合态势大盘](./docs/screenshots/dashboard.png) | ![安全画像与 SOC 审计](./docs/screenshots/security.png) |

| AI SRE Copilot（成对自愈与回滚卡片） | 多智能体推演工作台（LangGraph 7 节点） |
| :---: | :---: |
| ![AI SRE Copilot](./docs/screenshots/copilot.png) | ![多智能体推演工作台](./docs/screenshots/workflow.png) |

| 人机协同审批中心（双人会签与爆炸半径） | 受控交互终端（信用分熔断与 AST 拦截） |
| :---: | :---: |
| ![人机协同审批中心](./docs/screenshots/approvals.png) | ![受控交互终端](./docs/screenshots/terminal.png) |

---

## 核心模块与技术栈

| 架构层级 | 技术栈 | 核心职责 |
| :--- | :--- | :--- |
| **执行与安全底座 (`go-core/`)** | Go 1.22+ | Shell AST 语法安全审计 (`mvdan.cc/sh/v3`)、会话级可逆脱敏、Docker 安全沙箱执行、`:50051` 守护进程 (`cmd/ops-daemon/main.go`) |
| **推理与业务中枢 (`py-brain/`)** | Python 3.11+ | LangGraph 多智能体状态机、RBAC/受控终端/安全画像、多级审批与爆炸半径、Drain 日志聚类、微服务治理、Linux SSH 主机接入、RAG 预案、Benchmark 与模型微调 |
| **现代前端控制台 (`frontend/`)** | Vue 3 + Vite 6 | 1Panel 风格 4 分组 11 视图控制台（观测感知 / 智能诊断 / 知识演练 / 安全执行），集成 Element Plus、Pinia、Chart.js |
| **云原生与多集群 (`k8s/`)** | CRD / Operator | `AIOpsRemediation` CRD 控制器调和闭环、Alertmanager 适配与多集群联邦 Quorum/Fencing 容灾调度 |
| **混沌靶场与监控 (`docker/`)** | Docker Compose | 5 大标准故障场景 (`bad-config`/`oom`/`disk-full`/`connection-pool`/`network-partition`) 与监控编排 |
| **跨语言契约 (`proto/`)** | Protobuf (`proto3`) | `proto/ops_service.proto` 定义跨语言安全审计与脱敏服务接口 |

---

## 文档导航

本项目采用 `rule-anchor` 收敛维护核心治理文档，不再保留冗余分散的说明文件：

| 文档路径 | 内容定位 |
| :--- | :--- |
| [.rule-anchor/RULES.md](./.rule-anchor/RULES.md) | 核心开发红线、安全约束、Zero-Emoji 门禁与 Non-Goals |
| [.rule-anchor/ARCHITECTURE.md](./.rule-anchor/ARCHITECTURE.md) | 完整目录结构、模块职责、前后端视图分组与关键技术决策 |
| [.rule-anchor/PLAN.md](./.rule-anchor/PLAN.md) | 已完成阶段基线与当前待办任务清单 |
| [.rule-anchor/config.json](./.rule-anchor/config.json) | `rule-anchor` 生命周期钩子配置（当前模式：`soft`） |
| [AGENTS.md](./AGENTS.md) | 面向 AI Coding Agent 的精简红线与工作流入口 |
| [frontend/README.md](./frontend/README.md) | Vue 3 前端工程目录与开发说明 |
| [docker/chaos-scenarios/](./docker/chaos-scenarios/) | 各混沌工程故障场景子目录及对应 README |

---

## 快速启动与验证

### 方式 A：Docker Compose 一键启动（推荐）

```powershell
# 一键构建并拉起 go-core (:50051) + py-brain (:8888) + frontend (:3000)
docker compose up --build -d
# 访问 http://localhost:3000
```

> 可在环境变量中传入 `LLM_API_KEY` 以启用在线大模型推演；未设置时默认使用确定性规则引擎。

### 方式 B：本地源码开发

```powershell
# 1. 启动 Go 安全守护进程 (默认监听 :50051)
cd go-core
go run cmd/ops-daemon/main.go

# 2. 启动 Web 控制台后端 (默认监听 :8888)
python run_web.py

# 3. 启动跨模块交互式验证控制台
$env:PYTHONIOENCODING="utf-8"
python demo.py

# 4. 启动 Vue 3 前端开发服务
cd frontend
npm run dev
```

常用测试命令：

```powershell
# Go AST 审计、脱敏与沙箱测试
cd go-core
go test -v -race ./pkg/...

# Python 单元与矩阵测试
cd py-brain
python -m pytest tests/
```

---

## 开源协议

本项目采用 [Apache License 2.0](./LICENSE) 开源许可证。
