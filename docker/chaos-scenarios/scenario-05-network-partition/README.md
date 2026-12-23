# Scenario 05: 微服务网络分区与级联雪崩故障 (Network Partition & Cascading Failure)

## 故障背景
生产微服务架构中，跨可用区专线抖动、网络分区或 iptables 策略误配置常引发 100% 丢包。
上游网关 Gateway (`:8084`) 同步调用下游 Order 服务 (`:8085`) 时发生长耗时超时阻塞，导致网关工作线程池快速耗尽，对外返回 `503 Service Unavailable` 或 `504 Gateway Timeout`，引发系统级雪崩。

## 自愈 SOP (RB-011)
通过动态下发熔断降级策略 (Circuit Breaker Fallback Mode)：
```bash
curl -X POST http://127.0.0.1:8084/circuit_breaker/enable
```
将下游异常接口调用隔离切换为本地兜底响应，立即恢复网关服务健康。
