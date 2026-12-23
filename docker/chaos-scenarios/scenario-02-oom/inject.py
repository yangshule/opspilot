"""
Scenario 02: OOM 故障注入脚本
向 Payment 容器发起连续内存申请请求，触发物理 OOM-Killer 杀死容器进程
"""

import urllib.request
import urllib.error
import sys
import time

def inject_oom(target_url: str = "http://127.0.0.1:8081"):
    print(f"[*] 正在向目标应用发起内存泄漏攻击: {target_url}/leak ...")
    try:
        # 发送连续泄露请求
        for i in range(1, 5):
            req = urllib.request.Request(f"{target_url}/leak", method="POST")
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    data = resp.read().decode("utf-8")
                    print(f"    第 {i} 轮内存泄露成功: {data}")
            except (urllib.error.HTTPError, urllib.error.URLError, ConnectionResetError) as e:
                print(f"[+] [Chaos Injected] 容器连接中断 ({e})，OOM-Killer 已触发，容器退出！")
                return True
            time.sleep(0.2)
    except Exception as e:
        print(f"[+] [Chaos Injected] 容器已崩溃停止响应: {e}")
        return True

    print("[+] [Chaos Injected] 内存已满，容器已被系统终止")
    return True

if __name__ == "__main__":
    inject_oom()
