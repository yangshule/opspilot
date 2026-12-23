#!/usr/bin/env bash
# OpsPilot Linux 虚拟机一键准备脚本 (支持 Ubuntu/Debian/CentOS/Rocky)
set -e

echo "=== [1/4] 检查 SSH 服务 (sshd) ==="
if command -v systemctl >/dev/null 2>&1; then
  if ! systemctl is-active --quiet ssh && ! systemctl is-active --quiet sshd; then
    echo "正在尝试启动 SSH 服务..."
    sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd 2>/dev/null || true
  fi
  echo "SSH 服务状态: $(systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null || echo unknown)"
else
  echo "未检测到 systemctl，请确认 sshd 已运行。"
fi

echo "=== [2/4] 本机可用 IP 地址 (供 OpsPilot 填入) ==="
hostname -I 2>/dev/null || ip -4 addr show | awk '/inet / && !/127.0.0.1/ {print $2}'

echo "=== [3/4] 检查常用运维组件 (systemd / docker / ss) ==="
command -v ss >/dev/null 2>&1 && echo "ss: 已安装" || echo "ss: 未安装 (建议安装 iproute2)"
command -v docker >/dev/null 2>&1 && echo "docker: $(docker --version)" || echo "docker: 未安装 (可选，仅影响容器自动发现)"

echo "=== [4/4] 可选安装原生 Go Agent (ops-daemon-linux-amd64) ==="
BIN_SRC="./ops-daemon-linux-amd64"
if [ -f "$BIN_SRC" ]; then
  echo "检测到 $BIN_SRC，正在部署为 systemd 服务 (监听 :50051)..."
  sudo install -m 755 "$BIN_SRC" /usr/local/bin/ops-daemon
  sudo tee /etc/systemd/system/ops-daemon.service >/dev/null <<'EOF'
[Unit]
Description=OpsPilot Safe Execution & AST Audit Daemon
After=network.target

[Service]
ExecStart=/usr/local/bin/ops-daemon
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now ops-daemon
  echo "ops-daemon 已启动！状态: $(systemctl is-active ops-daemon)"
else
  echo "当前目录未找到 ops-daemon-linux-amd64，将使用 SSH 零侵入直连模式（开箱即用）。"
fi

echo "完成！请在 OpsPilot ->「Linux 主机接入」填入以上 IP 与 SSH 凭据即可。"
