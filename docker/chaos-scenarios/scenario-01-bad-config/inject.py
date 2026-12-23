"""
Scenario 01: Nginx Bad Config 故障注入脚本
将损坏的 nginx_corrupted.conf 覆盖至生效配置，模拟配置变更发布故障
"""

import os
import shutil
import sys

def inject_fault():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    src_corrupted = os.path.join(base_dir, "nginx_corrupted.conf")
    dst_target = os.path.join(base_dir, "nginx.conf")

    if not os.path.exists(src_corrupted):
        print(f"[-] 错误: 未找到损坏配置文件: {src_corrupted}")
        sys.exit(1)

    shutil.copyfile(src_corrupted, dst_target)
    print(f"[+] [Chaos Injected] 已注入损坏的 Nginx 配置文件 (包含语法错误: unknown directive 'proxy_pas')")
    print(f"    目标生效路径: {dst_target}")
    return True

if __name__ == "__main__":
    inject_fault()
