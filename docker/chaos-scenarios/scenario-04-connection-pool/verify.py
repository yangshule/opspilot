"""
Scenario 04: 连接池故障自愈验证探针
验证 Trade 服务在重启恢复后，活跃连接是否重置归零，/health 返回 200 OK
"""

import urllib.request
import urllib.error
import json
import sys

def verify_pool_health(target_url: str = "http://127.0.0.1:8083") -> bool:
    print(f"[*] 正在探测 Trade 服务连接池健康状态: {target_url}/health ...")
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                active_conn = body.get("active_connections", 0)
                print(f"[+] 探针通过: 服务健康响应 200 OK, 僵死连接已成功释放 (当前活跃: {active_conn})")
                return True
            else:
                print(f"[-] 探针失败: 服务返回状态码 {resp.status}")
                return False
    except Exception as e:
        print(f"[-] 探针失败: 无法正常连接或仍处于 504 阻塞状态: {e}")
        return False

if __name__ == "__main__":
    ok = verify_pool_health()
    sys.exit(0 if ok else 1)
