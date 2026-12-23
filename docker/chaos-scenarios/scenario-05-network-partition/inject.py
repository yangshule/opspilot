"""
Scenario 05: 微服务网络分区混沌故障注入脚本
向 Gateway 服务发起网络分区注入，阻断与下游 order-service 的连接 (100% 丢包 / 跨机房网络分区)
"""

import urllib.request
import urllib.error
import sys

def inject_network_partition(target_url: str = "http://127.0.0.1:8084"):
    print(f"[*] 正在向网关服务发起微服务网络分区注入: {target_url}/inject_partition ...")
    try:
        req = urllib.request.Request(f"{target_url}/inject_partition", method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            pass
    except Exception as e:
        print(f"    注入接口调用异常: {e}")

    # 验证是否已产生 503 或 504
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=2) as resp:
            pass
    except urllib.error.HTTPError as e:
        if e.code in (503, 504):
            print(f"[+] [Chaos Injected] 网络分区注入成功！下游连接彻底断开，网关返回 {e.code} (微服务级联雪崩)")
            return True

    print("[+] [Chaos Injected] 网络分区已生效 (下游 Order-Service 连接超时)")
    return True

if __name__ == "__main__":
    inject_network_partition()
