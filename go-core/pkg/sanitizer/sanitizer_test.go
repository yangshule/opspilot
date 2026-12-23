package sanitizer

import (
	"strings"
	"testing"
)

func TestSanitizer(t *testing.T) {
	s := NewSanitizer()
	sessionID := "test-session-001"

	rawLog := `2026-10-13 14:22:01 ERROR Connection failed to 192.168.10.50:5432
User postgres with password="SuperSecretPassword123" failed authentication.
Secondary cluster at 10.0.1.20 using Bearer sk-ant-api0123456789abcdef token also rejected.`

	// 1. 脱敏测试
	sanitized, count := s.Sanitize(sessionID, rawLog)

	if count == 0 {
		t.Fatalf("Expected masked items > 0, got %d", count)
	}

	// 校验敏感词是否被抹除
	if strings.Contains(sanitized, "192.168.10.50") {
		t.Errorf("Raw IP still found in sanitized text: %s", sanitized)
	}
	if strings.Contains(sanitized, "SuperSecretPassword123") {
		t.Errorf("Password still found in sanitized text: %s", sanitized)
	}
	if strings.Contains(sanitized, "sk-ant-api0123456789abcdef") {
		t.Errorf("Secret Token still found in sanitized text: %s", sanitized)
	}

	// 校验占位符是否生成
	if !strings.Contains(sanitized, "__IP_") && !strings.Contains(sanitized, "{{V_IP_") {
		t.Errorf("Expected __IP_ placeholder in sanitized output: %s", sanitized)
	}
	if !strings.Contains(sanitized, "__TOKEN_") && !strings.Contains(sanitized, "{{SECRET_VAL_") {
		t.Errorf("Expected __TOKEN_ placeholder in sanitized output: %s", sanitized)
	}

	// 2. 模拟 LLM 基于占位符生成排查命令
	llmResponse := "建议重置节点 {{V_IP_1}} 的连接，并验证密钥 {{SECRET_VAL_1}}"

	// 3. 反向还原测试
	restored := s.Desanitize(sessionID, llmResponse)

	if !strings.Contains(restored, "192.168.10.50") {
		t.Errorf("Restored text failed to recover original IP: %s", restored)
	}
	if !strings.Contains(restored, "SuperSecretPassword123") {
		t.Errorf("Restored text failed to recover original password: %s", restored)
	}

	// 4. 销毁会话测试
	s.DestroySession(sessionID)
	afterDestroy := s.Desanitize(sessionID, llmResponse)
	if strings.Contains(afterDestroy, "192.168.10.50") {
		t.Errorf("Session destroyed but mapping still recovered: %s", afterDestroy)
	}
}
