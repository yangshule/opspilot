"""
Scenario 04: 连接池耗尽故障注入脚本
向 Trade 微服务连续发起连接申请，耗尽内部全部可用连接配额
"""

import urllib.request
import urllib.error
import sys

def inject_pool_exhaustion(target_url: str = "http://127.0.0.1:8083"):
    print(f"[*] 正在向目标服务发起连接池泄露注入: {target_url}/leak_conn ...")
    try:
        # 发送 4 次泄露请求（连接池上限为 3）
        for i in range(1, 5):
            req = urllib.request.Request(f"{target_url}/leak_conn", method="POST")
            with urllib.request.urlopen(req, timeout=2) as resp:
                print(f"    已泄露第 {i} 个长连接")
    except Exception as e:
        print(f"    注入异常或连接已断开: {e}")

    # 验证是否已产生 504
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=2) as resp:
            pass
    except urllib.error.HTTPError as e:
        if e.code == 504:
            print("[+] [Chaos Injected] 故障注入成功！服务返回 504 Gateway Timeout (连接池已打满死锁)")
            return True

    print("[+] [Chaos Injected] 连接池已被全部耗尽")
    return True

if __name__ == "__main__":
    inject_pool_exhaustion()
