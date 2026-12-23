"""
官方原生 Grafana (Official Native Grafana Enterprise 10.2.0) 自动化下载、预配与启动器
自动从国内华为云官方镜像源拉取 Windows 绿色免安装版二进制，
自动配置数据源与 AIOps 生产监控大盘，免安装、零 Docker 依赖，直接拉起正统官方 Grafana 服务。
"""

import os
import sys
import time
import zipfile
import urllib.request
import subprocess
import webbrowser
import shutil

# 适配 Windows 控制台编码
if sys.platform == "win32":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
GRAFANA_DIR = os.path.join(ROOT_DIR, "grafana-10.2.0")
ZIP_PATH = os.path.join(ROOT_DIR, "grafana-enterprise-10.2.0.windows-amd64.zip")
DOWNLOAD_URL = "https://mirrors.huaweicloud.com/grafana/10.2.0/grafana-enterprise-10.2.0.windows-amd64.zip"

def download_grafana():
    if os.path.exists(os.path.join(GRAFANA_DIR, "bin", "grafana-server.exe")):
        print("[+] 官方原生 Grafana 二进制已就绪，跳过下载。")
        return True

    if not os.path.exists(ZIP_PATH):
        print(f"[*] 正在从华为云镜像源高速下载官方原生 Grafana (约 153MB) ...")
        print(f"    下载链接: {DOWNLOAD_URL}")
        
        def reporthook(blocknum, blocksize, totalsize):
            readsofar = blocknum * blocksize
            if totalsize > 0:
                percent = readsofar * 1e2 / totalsize
                s = f"\r    下载进度: {percent:5.1f}% [{readsofar / 1024 / 1024:5.1f}MB / {totalsize / 1024 / 1024:5.1f}MB]"
                sys.stdout.write(s)
                sys.stdout.flush()

        urllib.request.urlretrieve(DOWNLOAD_URL, ZIP_PATH, reporthook)
        print("\n[+] 官方压缩包下载完成！")

    print("[*] 正在解压至项目本地目录: grafana-10.2.0 ...")
    with zipfile.ZipFile(ZIP_PATH, 'r') as zip_ref:
        zip_ref.extractall(ROOT_DIR)
    print("[+] 解压完成！")

    # 清理安装包释放空间
    if os.path.exists(ZIP_PATH):
        try:
            os.remove(ZIP_PATH)
        except Exception:
            pass
    return True

def provision_grafana():
    """将 AIOps 大盘与免密访问写入 Grafana 配置目录"""
    conf_dir = os.path.join(GRAFANA_DIR, "conf")
    prov_ds_dir = os.path.join(conf_dir, "provisioning", "datasources")
    prov_db_dir = os.path.join(conf_dir, "provisioning", "dashboards")
    os.makedirs(prov_ds_dir, exist_ok=True)
    os.makedirs(prov_db_dir, exist_ok=True)

    # 1. 配置免密直通（无需繁琐输入密码，直接以 Admin 打开）
    custom_ini = os.path.join(conf_dir, "custom.ini")
    ini_content = """[security]
admin_user = admin
admin_password = admin
allow_embedding = true

[auth.anonymous]
enabled = true
org_role = Admin

[users]
allow_sign_up = false
"""
    with open(custom_ini, "w", encoding="utf-8") as f:
        f.write(ini_content)

    # 2. 复制 Dashboards 与 Datasources 自动预配文件
    src_prov = os.path.join(ROOT_DIR, "docker", "monitoring", "grafana", "provisioning")
    src_ds = os.path.join(src_prov, "datasources", "datasources.yml")
    src_db = os.path.join(src_prov, "dashboards", "dashboards.yml")
    src_json = os.path.join(src_prov, "dashboards", "aiops_dashboard.json")

    if os.path.exists(src_ds):
        shutil.copyfile(src_ds, os.path.join(prov_ds_dir, "datasources.yml"))
    
    dashboards_yml_content = """apiVersion: 1
providers:
  - name: 'AIOps Dashboards'
    orgId: 1
    folder: 'AIOps'
    type: file
    disableDeletion: false
    editable: true
    options:
      path: conf/provisioning/dashboards
"""
    with open(os.path.join(prov_db_dir, "dashboards.yml"), "w", encoding="utf-8") as f:
        f.write(dashboards_yml_content)

    if os.path.exists(src_json):
        shutil.copyfile(src_json, os.path.join(prov_db_dir, "aiops_dashboard.json"))
    
    print("[+] Grafana 官方数据源与 AIOps 大盘配置注入完成。")

def start_native_grafana():
    download_grafana()
    provision_grafana()

    bin_path = os.path.join(GRAFANA_DIR, "bin", "grafana-server.exe")
    if not os.path.exists(bin_path):
        print(f"[-] 未找到可执行文件: {bin_path}")
        return

    print("\n" + "=" * 72)
    print("[+] [官方原生 Grafana Enterprise 服务正在拉起...]")
    print("   • 核心进程: bin/grafana-server.exe (100% 官方正版二进制)")
    print("   • 访问地址: http://127.0.0.1:3000")
    print("   • 权限策略: 已配置免密直通 (Admin 身份自动登入)")
    print("   • 按 Ctrl + C 可退出并停止 Grafana 服务")
    print("=" * 72 + "\n")

    proc = subprocess.Popen([bin_path], cwd=GRAFANA_DIR)

    # 等待端口监听就绪
    time.sleep(2.5)
    target_url = "http://127.0.0.1:3000/d/aiops-main-dash/aiops"
    try:
        webbrowser.open(target_url)
    except Exception:
        pass

    try:
        proc.wait()
    except KeyboardInterrupt:
        print("\n[*] 正在关闭原生 Grafana 服务...")
        proc.terminate()
        proc.wait(timeout=3)
        print("[+] 原生 Grafana 服务已安全退出。")

if __name__ == "__main__":
    start_native_grafana()
