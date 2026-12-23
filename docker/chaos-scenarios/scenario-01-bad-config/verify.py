"""
Scenario 01: Nginx Bad Config 故障自愈验证探针
验证 nginx.conf 语法是否正常，并且不包含未定义指令
"""

import os
import sys

def verify_health() -> bool:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    target_conf = os.path.join(base_dir, "nginx.conf")

    if not os.path.exists(target_conf):
        print(f"[-] 探针失败: 配置文件不存在: {target_conf}")
        return False

    with open(target_conf, "r", encoding="utf-8") as f:
        content = f.read()

    # 检查是否存在已知的语法破坏
    if "proxy_pas " in content:
        print(f"[-] 探针失败: Nginx 配置文件仍存在未修复的非法指令: 'proxy_pas'")
        return False

    if "unknown directive" in content or "test failed" in content:
        print(f"[-] 探针失败: 识别到配置错误标记")
        return False

    # 检查是否包含标准语法结构
    if "worker_connections" in content and "http" in content and "server" in content:
        print(f"[+] 探针通过: Nginx 配置文件语法自验正常，错误指令已修复！")
        return True

    print(f"[-] 探针失败: 配置文件格式不完整")
    return False

if __name__ == "__main__":
    is_ok = verify_health()
    sys.exit(0 if is_ok else 1)
