package sanitizer

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSanitizerMatrix(t *testing.T) {
	s := NewSanitizer()
	defer s.Close()

	// -------------------------------------------------------------
	// 一、 正向功能测试（脱敏与还原闭环）
	// -------------------------------------------------------------
	t.Run("TC-FUNC-01_标准IPv4与IPv6脱敏与还原", func(t *testing.T) {
		sess := "sess-func-01"
		input := "内网节点 192.168.1.10 与公网 8.8.8.8 及 IPv6 节点 fe80::1ff:fe23:4567:890a 发生通信异常"
		sanitized, count := s.Sanitize(sess, input)

		if count != 3 {
			t.Errorf("Expected 3 masked items, got %d. Output: %s", count, sanitized)
		}
		if strings.Contains(sanitized, "192.168.1.10") || strings.Contains(sanitized, "8.8.8.8") || strings.Contains(sanitized, "fe80::1ff:fe23:4567:890a") {
			t.Errorf("Raw IP leaked in sanitized text: %s", sanitized)
		}
		if !strings.Contains(sanitized, "__IP_1__") || !strings.Contains(sanitized, "__IP_2__") || !strings.Contains(sanitized, "__IP_3__") {
			t.Errorf("Expected __IP_1__, __IP_2__, __IP_3__ in output: %s", sanitized)
		}

		restored := s.Desanitize(sess, sanitized)
		if restored != input {
			t.Errorf("Restored text mismatch.\nExpected: %s\nGot:      %s", input, restored)
		}
	})

	t.Run("TC-FUNC-02_多类型敏感Token脱敏与还原", func(t *testing.T) {
		sess := "sess-func-02"
		jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		sk := "sk-proj-abc1234567890abcdef12345"
		akia := "AKIAIOSFODNN7EXAMPLE"
		input := fmt.Sprintf("Authorization: Bearer %s; CloudKey: %s; LLM: %s", jwt, akia, sk)

		sanitized, count := s.Sanitize(sess, input)
		if count < 3 {
			t.Errorf("Expected at least 3 tokens masked, got %d. Output: %s", count, sanitized)
		}
		// 验证 Bearer 协议前缀保留
		if !strings.Contains(sanitized, "Bearer __TOKEN_") {
			t.Errorf("Expected Bearer prefix preserved, got: %s", sanitized)
		}
		if strings.Contains(sanitized, jwt) || strings.Contains(sanitized, sk) || strings.Contains(sanitized, akia) {
			t.Errorf("Secret Token leaked in sanitized text: %s", sanitized)
		}

		restored := s.Desanitize(sess, sanitized)
		if restored != input {
			t.Errorf("Restored tokens mismatch.\nExpected: %s\nGot:      %s", input, restored)
		}
	})

	t.Run("TC-FUNC-03_同一请求内重复敏感实体映射", func(t *testing.T) {
		sess := "sess-func-03"
		input := "源IP 10.0.0.1 向目标 10.0.0.2 发起连接，10.0.0.1 响应超时"
		sanitized, count := s.Sanitize(sess, input)

		// 两个 10.0.0.1 必须复用同一个占位符
		if count != 2 {
			t.Errorf("Expected 2 unique entities masked, got %d", count)
		}
		if strings.Count(sanitized, "__IP_1__") != 2 {
			t.Errorf("Expected __IP_1__ to appear 2 times for 10.0.0.1, got: %s", sanitized)
		}
		if strings.Count(sanitized, "__IP_2__") != 1 {
			t.Errorf("Expected __IP_2__ for 10.0.0.2, got: %s", sanitized)
		}

		restored := s.Desanitize(sess, sanitized)
		if restored != input {
			t.Errorf("Restored text mismatch.\nExpected: %s\nGot:      %s", input, restored)
		}
	})

	t.Run("TC-FUNC-04_下游内容改写后的精准还原", func(t *testing.T) {
		sess := "sess-func-04"
		_ , _ = s.Sanitize(sess, "源 10.0.0.1 到 10.0.0.2 带 token sk-proj-1234567890abcdef12345")

		llmRewritten := "请检查 __IP_2__ 的防火墙是否拦截了来自 __IP_1__ 且携带 __TOKEN_1__ 的请求"
		restored := s.Desanitize(sess, llmRewritten)

		expected := "请检查 10.0.0.2 的防火墙是否拦截了来自 10.0.0.1 且携带 sk-proj-1234567890abcdef12345 的请求"
		if restored != expected {
			t.Errorf("Downstream rewrite restore failed.\nExpected: %s\nGot:      %s", expected, restored)
		}
	})

	// -------------------------------------------------------------
	// 二、 会话状态与生命周期测试（业务逻辑交互 - 核心）
	// -------------------------------------------------------------
	t.Run("TC-SESS-01_单会话多轮交互指代一致性", func(t *testing.T) {
		sess := "sess-multi-turn"
		round1 := "节点 10.0.0.1 故障"
		s1, _ := s.Sanitize(sess, round1)
		if !strings.Contains(s1, "__IP_1__") {
			t.Fatalf("Round 1 expected __IP_1__, got: %s", s1)
		}

		round2 := "重启 10.0.0.1 与 10.0.0.5"
		s2, _ := s.Sanitize(sess, round2)
		if !strings.Contains(s2, "重启 __IP_1__ 与 __IP_2__") {
			t.Errorf("Round 2 failed to reuse __IP_1__ or allocate __IP_2__. Got: %s", s2)
		}
	})

	t.Run("TC-SESS-02_跨会话映射强隔离", func(t *testing.T) {
		s.Sanitize("sess-isolated-1", "主机 172.16.0.99 故障")

		// 在未包含此 IP 的会话 2 中直接传入占位符
		s2Restored := s.Desanitize("sess-isolated-2", "查询 __IP_1__ 状态")
		if strings.Contains(s2Restored, "172.16.0.99") {
			t.Errorf("Cross-session security breach: sess-isolated-2 recovered S1's IP: %s", s2Restored)
		}
		if s2Restored != "查询 __IP_1__ 状态" {
			t.Errorf("Expected __IP_1__ unchanged, got: %s", s2Restored)
		}
	})

	t.Run("TC-SESS-03_跨会话同值映射独立性", func(t *testing.T) {
		s.Sanitize("sess-indep-1", "A: 10.0.0.1, B: 10.0.0.2") // 10.0.0.2 是 __IP_2__
		s2Out, _ := s.Sanitize("sess-indep-2", "B: 10.0.0.2") // 10.0.0.2 在 S2 中必须独立计数为 __IP_1__

		if !strings.Contains(s2Out, "B: __IP_1__") {
			t.Errorf("Expected 10.0.0.2 to be __IP_1__ in independent session 2, got: %s", s2Out)
		}
	})

	t.Run("TC-SESS-04_会话TTL过期销毁与续期", func(t *testing.T) {
		sess := "sess-ttl-test"
		s.SetSessionTTL(sess, 50*time.Millisecond)
		s.Sanitize(sess, "节点 192.168.100.200 异常")

		// 立即还原应成功
		r1 := s.Desanitize(sess, "恢复 __IP_1__")
		if !strings.Contains(r1, "192.168.100.200") {
			t.Errorf("Immediate restore failed: %s", r1)
		}

		// 等待 70ms 触发过期
		time.Sleep(70 * time.Millisecond)
		r2 := s.Desanitize(sess, "恢复 __IP_1__")
		if strings.Contains(r2, "192.168.100.200") {
			t.Errorf("Session should have expired after TTL, but IP was still recovered: %s", r2)
		}
	})

	// -------------------------------------------------------------
	// 三、 边界值与误杀率验证（等价类与 False Positives）
	// -------------------------------------------------------------
	t.Run("TC-FP-01_类IP格式非敏感文本防误杀", func(t *testing.T) {
		sess := "sess-fp-01"
		input := "更新软件 v1.2.3.4 和 2.0.15.8-release 以及 第 3.1.2.4 节 规定，非法IP 256.100.0.1 和 192.168.1.999 不应脱敏"
		sanitized, count := s.Sanitize(sess, input)

		if count > 0 {
			t.Errorf("Expected 0 items masked, got %d. Output: %s", count, sanitized)
		}
		if sanitized != input {
			t.Errorf("False positive triggered on non-IP text.\nExpected: %s\nGot:      %s", input, sanitized)
		}
	})

	t.Run("TC-FP-02_保留地址与回环地址策略", func(t *testing.T) {
		sess := "sess-fp-02"
		input := "本地回环 127.0.0.1 与 ::1，监听 0.0.0.0，广播 255.255.255.255，子网掩码 255.255.255.0"
		sanitized, count := s.Sanitize(sess, input)

		if count > 0 {
			t.Errorf("Expected loopback/unspecified/broadcast/netmask to be kept, got %d masked. Output: %s", count, sanitized)
		}
		if sanitized != input {
			t.Errorf("Expected exact match without modifying whitelisted addresses, got: %s", sanitized)
		}
	})

	t.Run("TC-FP-03_类Token普通长字符串防误杀", func(t *testing.T) {
		sess := "sess-fp-03"
		input := "路径: /usr/local/lib/python3.11/site-packages; Commit: 4b825dc642cb6eb9a060e54bf8d69288fbee4904; URL: https://github.com/kubernetes/kubernetes/blob/master/README.md"
		sanitized, count := s.Sanitize(sess, input)

		if count > 0 {
			t.Errorf("Expected 0 tokens masked for normal paths/hashes/URLs, got %d. Output: %s", count, sanitized)
		}
	})

	t.Run("TC-EDGE-01_复杂粘连边界切分准确性", func(t *testing.T) {
		sess := "sess-edge-01"
		input := `{"host":"https://192.168.1.1:8080/api","key":"sk-abcdef1234567890abcdef1234567890"}服务器10.0.0.1异常`
		sanitized, count := s.Sanitize(sess, input)

		if count != 3 {
			t.Errorf("Expected 3 items masked (2 IPs + 1 token), got %d. Output: %s", count, sanitized)
		}
		// 校验引号、冒号、端口号 :8080 及中文保持完好
		expectedFormat := `{"host":"https://__IP_1__:8080/api","key":"__TOKEN_1__"}服务器__IP_2__异常`
		if sanitized != expectedFormat {
			t.Errorf("Complex boundary format mismatch.\nExpected: %s\nGot:      %s", expectedFormat, sanitized)
		}

		restored := s.Desanitize(sess, sanitized)
		if restored != input {
			t.Errorf("Complex boundary restore failed.\nExpected: %s\nGot:      %s", input, restored)
		}
	})

	// -------------------------------------------------------------
	// 四、 异常场景、容错与安全性测试（Robustness & Security）
	// -------------------------------------------------------------
	t.Run("TC-ERR-01_流式传输跨Chunk截断还原", func(t *testing.T) {
		sess := "sess-stream-01"
		s.Sanitize(sess, "服务 10.0.0.1 正在启动")

		streamer := s.NewStreamDesanitizer(sess)

		// 模拟 SSE 跨包拆分占位符 "__IP_1__"
		chunk1 := "正在连接 __IP"
		chunk2 := "_1__ 请稍候"

		out1 := streamer.Feed(chunk1)
		out2 := streamer.Feed(chunk2)
		out3 := streamer.Flush()

		combined := out1 + out2 + out3
		expected := "正在连接 10.0.0.1 请稍候"

		if out1 != "正在连接 " {
			t.Errorf("Chunk 1 should buffer incomplete placeholder '__IP', got: %q", out1)
		}
		if combined != expected {
			t.Errorf("Stream desanitize combined result mismatch.\nExpected: %s\nGot:      %s", expected, combined)
		}
	})

	t.Run("TC-ERR-02_下游轻微破坏占位符大小写容错", func(t *testing.T) {
		sess := "sess-err-02"
		s.Sanitize(sess, "节点 10.0.0.1 连接")

		// 模拟下游 LLM 返回小写占位符 __ip_1__
		lowercaseResp := "建议检查 __ip_1__ 的运行状态"
		restored := s.Desanitize(sess, lowercaseResp)

		if !strings.Contains(restored, "10.0.0.1") {
			t.Errorf("Failed to restore lowercase placeholder '__ip_1__'. Got: %s", restored)
		}
	})

	t.Run("TC-ERR-03_恶意伪造占位符注入防碰撞与容错", func(t *testing.T) {
		sess := "sess-err-03"
		// 原始输入中恶意注入了字面量 __IP_1__ 与未定义的 __IP_999__
		input := "日志原文包含字面量 __IP_1__ 与未知 __IP_999__，实际受累节点为 10.0.0.1"
		sanitized, _ := s.Sanitize(sess, input)

		// 新分配的 10.0.0.1 会成为真正的 __IP_1__
		restored := s.Desanitize(sess, sanitized)

		if restored != input {
			t.Errorf("Placeholder injection collision occurred.\nExpected: %s\nGot:      %s", input, restored)
		}
	})

	t.Run("TC-PERF-01_超长文本与ReDoS防御", func(t *testing.T) {
		sess := "sess-perf-01"
		start := time.Now()

		// 构造 5000 个不同 IP
		var builder strings.Builder
		for i := 0; i < 2000; i++ {
			builder.WriteString(fmt.Sprintf("log entry %d from 10.%d.%d.%d token sk-proj-%020d;\n", i, (i>>16)&255, (i>>8)&255, i&255, i))
		}
		bigText := builder.String()

		sanitized, count := s.Sanitize(sess, bigText)
		if count == 0 {
			t.Fatalf("Expected large text to sanitize successfully")
		}
		_ = s.Desanitize(sess, sanitized)

		// 构造恶意半闭合长字符串 (测试正则灾难性回溯)
		maliciousInput := strings.Repeat("192.168.1.", 5000)
		_, _ = s.Sanitize(sess, maliciousInput)

		duration := time.Since(start)
		if duration > sanitizerPerfBudget {
			t.Errorf("Performance test took too long: %v (expected < %v)", duration, sanitizerPerfBudget)
		}
	})
}
