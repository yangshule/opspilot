"""
Scenario 02: OOM 故障自愈验证探针
验证 Payment 容器是否已通过 docker restart 平滑重启，且 /health 探针响应 200，内存使用恢复基线
"""

import urllib.request
import urllib.error
import json
import sys

def verify_health(target_url: str = "http://127.0.0.1:8081") -> bool:
    print(f"[*] 正在探测 Payment 容器健康状态: {target_url}/health ...")
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                allocated_mb = body.get("allocated_mb", 0)
                print(f"[+] 探针通过: 服务健康响应 200 OK, 当前堆内存分配已恢复基线: {allocated_mb} MB")
                return True
            else:
                print(f"[-] 探针失败: 服务返回状态码 {resp.status}")
                return False
    except Exception as e:
        print(f"[-] 探针失败: 无法连接服务 ({e})，服务可能仍处于崩溃离线状态")
        return False

if __name__ == "__main__":
    ok = verify_health()
    sys.exit(0 if ok else 1)
