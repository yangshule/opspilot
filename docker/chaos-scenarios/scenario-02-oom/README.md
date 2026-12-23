# 混沌故障靶场场景：应用内存突增与 OOM 崩溃故障 (Scenario 02: OOM Crash)

## 故障描述
模拟微服务由于大对象缓存未释放或并发暴涨引发内存泄漏，在受限的 64MB 容器环境中触发 Linux 内核 OOM-Killer 强行终止（退出码 137）。

## 靶场目标
1. **Agent 介入**：获取容器日志与 Prometheus `container_memory_usage_percent` 指标（>90%）。
2. **根因归因 (RCA)**：准确定位为内存泄漏与系统 OOM 崩溃。
3. **安全自愈操作**：依据 SOP `RB-001` 执行 `docker restart app-payment` 进行平滑重启。
4. **断言验证**：执行 `verify.py`，确认容器重新在线，内存占用清零并恢复 HTTP 200。
