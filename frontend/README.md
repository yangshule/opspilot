# OpsPilot Frontend (1Panel Architecture Edition)

本项目是基于开源运维面板 [1Panel](https://github.com/1Panel-dev/1Panel) 前端工业级架构全新打造的 **OpsPilot AIOps 智能运维工作台**。

---

## 1. 技术栈与设计系统

- **核心框架**：Vue 3 (Composition API / `<script setup>`) + TypeScript 5
- **构建工具**：Vite 6 + SASS
- **UI 组件库**：Element Plus (Dark Mode)
- **状态与路由**：Pinia + Vue Router 4
- **图表时序引擎**：Chart.js
- **设计规范**：1Panel Slate Dark 企业级配色（深色石板灰背景 `#0e121b` / `#131722` / `#181d2a`，搭配 1Panel 标志蓝 `#005fb8`）

---

## 2. 目录结构

```
frontend/
├── package.json               # 依赖与脚本
├── vite.config.ts             # Vite 构建与开发代理配置
├── tsconfig.json              # TypeScript 编译配置
├── index.html                 # HTML 入口
└── src/
    ├── main.ts                # 应用启动入口
    ├── App.vue                # 根组件
    ├── api/                   # RESTful / SSE 接口封装
    │   ├── client.ts          # Axios 统一拦截器
    │   └── ops.ts             # 状态、指标、告警、审批、混沌、Copilot、预案 API
    ├── layout/                # 1Panel 核心布局壳
    │   ├── index.vue          # 主布局框架
    │   ├── Sidebar.vue        # 折叠侧边栏导航
    │   └── Header.vue         # 顶部态势栏（面包屑 + 水位计 + 状态 Tag）
    ├── router/                # 路由配置
    │   └── index.ts
    ├── styles/                # 1Panel 样式变量与主题
    │   └── theme.scss
    └── views/                 # 六大功能模块视图
        ├── dashboard/         # 综合态势大盘
        ├── workflow/          # 多智能体推演工作台
        ├── approvals/         # 人机协同审批中心
        ├── chaos/             # 混沌工程靶场
        ├── copilot/           # AI SRE Copilot 终端
        └── runbooks/          # SOP 预案知识库
```

---

## 3. 本地开发与联调

### 启动 Python 后端服务
在根目录下启动：
```bash
python run_web.py
# 后端服务监听在 http://127.0.0.1:8000
```

### 启动 Vue 3 前端开发服务器
```bash
cd frontend
npm install
npm run dev
# 前端服务监听在 http://localhost:3000，自动反向代理 /api 到 8000 端口
```

### 构建打包
```bash
npm run build
# 产物输出至 dist/ 目录
```
