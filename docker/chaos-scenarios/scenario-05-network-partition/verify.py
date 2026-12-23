"""
Scenario 05: 微服务网络分区自愈验证探针
验证 Gateway 服务在熔断降级或网络分区解除后，/health 是否恢复 200 OK
"""

import urllib.request
import urllib.error
import json
import sys

def verify_gateway_health(target_url: str = "http://127.0.0.1:8084") -> bool:
    print(f"[*] 正在探测 Gateway 网关服务健康状态: {target_url}/health ...")
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                cb_status = body.get("circuit_breaker", "UNKNOWN")
                print(f"[+] 探针通过: 服务健康响应 200 OK (熔断降级状态: {cb_status})")
                return True
            else:
                print(f"[-] 探针失败: 服务返回状态码 {resp.status}")
                return False
    except urllib.error.HTTPError as e:
        print(f"[-] 探针失败: 服务返回异常状态码 HTTP {e.code} (微服务网络分区仍未解除)")
        return False
    except Exception as e:
        print(f"[-] 探针失败: 连接超时或无法访问: {e}")
        return False

if __name__ == "__main__":
    ok = verify_gateway_health()
    sys.exit(0 if ok else 1)
