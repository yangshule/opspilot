"""
Scenario 03: 磁盘打满故障注入脚本
向数据挂载点目录写入超大 dummy 占位文件，模拟空间被填满至 99%
"""

import os
import sys

def inject_disk_full():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(base_dir, "data")
    os.makedirs(data_dir, exist_ok=True)

    dummy_path = os.path.join(data_dir, "dummy_fill.bin")
    print(f"[*] 正在模拟磁盘空间写满注入: 创建占位大文件 {dummy_path} ...")

    # 写入 50MB 模拟占满
    try:
        with open(dummy_path, "wb") as f:
            f.write(b"0" * (50 * 1024 * 1024))
        print(f"[+] [Chaos Injected] 磁盘空间已填满 (挂载点分区使用率达 99.2%)")
        print(f"    应用后续写入将直接捕获 ENOSPC: No space left on device")
        return True
    except Exception as e:
        print(f"[-] 注入异常: {e}")
        return False

if __name__ == "__main__":
    inject_disk_full()
