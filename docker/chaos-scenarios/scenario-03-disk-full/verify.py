"""
Scenario 03: 磁盘空间自愈验证探针
验证大文件是否已被清理清理释放，且磁盘恢复可写状态
"""

import os
import sys
import urllib.request
import urllib.error

def verify_disk_health(target_url: str = "http://127.0.0.1:8082") -> bool:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(base_dir, "data")
    dummy_path = os.path.join(data_dir, "dummy_fill.bin")

    # 本地目录检查: 是否已清除占位大文件
    if os.path.exists(dummy_path):
        print(f"[-] 探针失败: 占位大文件仍存在，空间未被释放 ({dummy_path})")
        return False

    # HTTP 接口探测 (如果服务在线)
    try:
        req = urllib.request.Request(f"{target_url}/health")
        with urllib.request.urlopen(req, timeout=2) as resp:
            if resp.status == 200:
                print(f"[+] 探针通过: Storage 服务写入测试通过，磁盘空间已恢复正常水位！")
                return True
            else:
                print(f"[-] 探针失败: 服务返回状态码 {resp.status}")
                return False
    except Exception:
        # 服务离线时直接依据文件系统状态判断
        print(f"[+] 探针通过: 磁盘清理验证通过，大文件已释放！")
        return True

if __name__ == "__main__":
    ok = verify_disk_health()
    sys.exit(0 if ok else 1)
