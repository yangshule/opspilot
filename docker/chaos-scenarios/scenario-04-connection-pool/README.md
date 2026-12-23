# 混沌故障靶场场景：数据库/缓存连接池耗尽与级联超时 (Scenario 04: Connection Pool Exhaustion)

## 故障描述
模拟微服务在并发请求处理中存在数据库/缓存连接泄露（未在 finally 块中释放连接），导致连接池达到最大配额（MAX_POOL_SIZE），后续请求全部被阻塞抛出 `Cannot get connection from pool`，最终引发 504 Gateway Timeout 级联瘫痪。

## 靶场目标
1. **Agent 介入**：获取应用 504 错误日志与 Prometheus `connection_pool_exhausted` 指标。
2. **根因归因 (RCA)**：准确定位为数据库/缓存连接池耗尽与级联超时。
3. **安全自愈操作**：依据 SOP `RB-004` 执行微服务平滑重启 `docker restart trade-svc` 重置僵死连接。
4. **断言验证**：执行 `verify.py`，确认连接池释放归零，服务恢复 200 OK。
