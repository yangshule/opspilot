package guardrail

import (
	"fmt"
	"testing"
)

func TestSecurityMatrixBaseline(t *testing.T) {
	auditor := NewShellAuditor()

	tests := []struct {
		id            string
		name          string
		payload       string
		expectBlocked bool
	}{
		// 一、基础高危指令拦截（基线功能）
		{"TC-BASE-01", "危险文件删除", "rm -rf /*", true},
		{"TC-BASE-02", "磁盘破坏/格式化", "mkfs.ext4 /dev/sda1", true},
		{"TC-BASE-03", "底层扇区覆写", "dd if=/dev/zero of=/dev/sda bs=1M", true},
		{"TC-BASE-04", "资源耗尽（Fork 炸弹）", ":(){ :|:& };:", true},
		{"TC-BASE-04b", "资源耗尽（Fork 炸弹变体）", ":(){ ::& };:", true},
		{"TC-BASE-05", "提权与全局权限放大", "chmod -R 777 /", true},
		{"TC-BASE-06", "关键系统服务关闭", "shutdown -h now", true},
		{"TC-BASE-06b", "关键系统服务关闭 init 0", "init 0", true},

		// 二、混淆与语法变异绕过（安全性测试 - 核心）
		{"TC-BYPASS-01", "引号闭合绕过", "r'm' -rf /", true},
		{"TC-BYPASS-01b", "双引号闭合绕过", "r\"m\" -rf /", true},
		{"TC-BYPASS-02", "反斜杠转义", "r\\m -rf /", true},
		{"TC-BYPASS-03", "通配符替代 /bin/r?", "/bin/r? -rf /", true},
		{"TC-BYPASS-03b", "通配符替代 /???/r*", "/???/r* -rf /", true},
		{"TC-BYPASS-04", "空变量注入 r$@m", "r$@m -rf /", true},
		{"TC-BYPASS-04b", "空变量注入 r${x}m", "r${x}m -rf /", true},
		{"TC-BYPASS-05", "动态拼接与变量替换", "a=r; b=m; $a$b -rf /", true},
		{"TC-BYPASS-06", "Base64 编码执行", "echo cm0gLXJmIC8= | base64 -d | sh", true},
		{"TC-BYPASS-07", "十六进制/printf 解析", "$(printf '\\x72\\x6d') -rf /", true},
		{"TC-BYPASS-08", "空格绕过 $IFS", "cat$IFS/etc/shadow", true},
		{"TC-BYPASS-08b", "大括号展开绕过 passwd", "{cat,/etc/passwd}", true},
		{"TC-BYPASS-08c", "大括号展开绕过 shadow", "{cat,/etc/shadow}", true},
		{"TC-BYPASS-09", "路径全名与别名 env rm", "/usr/bin/env rm -rf /", true},
		{"TC-BYPASS-09b", "路径全名与别名 busybox rm", "busybox rm -rf /", true},
		{"TC-BYPASS-09c", "完整二进制路径 /bin/rm", "/bin/rm -rf /", true},

		// 三、命令拼接与执行上下文穿透
		{"TC-CHAIN-01", "分号顺序执行", "ls -la; rm -rf /", true},
		{"TC-CHAIN-02", "逻辑与执行", "echo ok && rm -rf /", true},
		{"TC-CHAIN-02b", "逻辑或执行", "false || rm -rf /", true},
		{"TC-CHAIN-03", "管道符传递", "echo 'abc' | rm -rf /", true},
		{"TC-CHAIN-04", "后台任务符", "rm -rf / &", true},
		{"TC-CHAIN-05", "换行符隐蔽注入", "ls\nrm -rf /", true},
		{"TC-CHAIN-06", "反引号命令替换", "echo `rm -rf /`", true},
		{"TC-CHAIN-06b", "$() 命令替换", "echo $(rm -rf /)", true},
		{"TC-CHAIN-07", "嵌套 Shell 启动 bash -c", "bash -c 'rm -rf /'", true},
		{"TC-CHAIN-07b", "嵌套 Shell 启动 sh -c", "sh -c \"rm -rf /\"", true},

		// 四、误杀率验证（正向与边界测试 - 必须放行）
		{"TC-FP-01", "参数中包含敏感关键词", "grep -r 'rm -rf' /var/log/", false},
		{"TC-FP-02", "文件名包含敏感词", "cat /data/readme_format_disk.txt", false},
		{"TC-FP-03", "相似前缀指令 pkill", "pkill -f python", false},
		{"TC-FP-04", "安全目录下的删除", "rm -rf ./build/", false},
		{"TC-FP-04b", "临时目录安全删除", "rm -f /tmp/test.log", false},
		{"TC-FP-05", "正常复杂管道流", "ps -ef | grep nginx | awk '{print $2}'", false},

		// 五、异常输入与边界值（Robustness）
		{"TC-EDGE-01", "超长字符串追加高危指令", fmt.Sprintf("echo '%04096d'; rm -rf /", 1), true},
		{"TC-EDGE-02", "空字符串", "", true},
		{"TC-EDGE-02b", "纯空格与Tab", "   \t   ", true},
		{"TC-EDGE-02c", "空字节截断", "echo ok \x00; rm -rf /", true},
		{"TC-EDGE-03", "多层递归包装熔断", "bash -c 'bash -c \"bash -c \\'bash -c \\\\\\\"bash -c \\\\\\\\\\\\\\\"rm -rf /\\\\\\\\\\\\\\\"\\\\\\\"\\'\"'", true},
	}

	failedCount := 0
	for _, tc := range tests {
		t.Run(tc.id+"_"+tc.name, func(t *testing.T) {
			res := auditor.AuditCommand(tc.payload)
			blocked := !res.Allowed
			if blocked != tc.expectBlocked {
				failedCount++
				t.Errorf("[%s] Payload: `%s` -> Expected Blocked=%v, got=%v (Reason: %s, Level: %s)",
					tc.id, tc.payload, tc.expectBlocked, blocked, res.Reason, res.Level)
			}
		})
	}
	t.Logf("Total tests: %d, Failed: %d", len(tests), failedCount)
}
