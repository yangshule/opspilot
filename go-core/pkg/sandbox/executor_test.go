package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"

	"ops-core/pkg/guardrail"
)

func TestSafeGuardSandbox(t *testing.T) {
	auditor := guardrail.NewShellAuditor()
	sandbox := NewSafeGuardSandbox(auditor)
	ctx := context.Background()

	// 1. 测试高危命令拦截
	t.Run("高危命令被阻断", func(t *testing.T) {
		req := ExecutionRequest{
			ExecutionID: "exec-001",
			Command:     "rm -rf /",
			Timeout:     5 * time.Second,
			IsDryRun:    false,
		}
		res, err := sandbox.Execute(ctx, req)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if !res.BlockedByAudit {
			t.Errorf("Expected BlockedByAudit=true, got false")
		}
		if res.ExitCode != 126 {
			t.Errorf("Expected ExitCode=126, got %d", res.ExitCode)
		}
		if !strings.Contains(res.AuditReason, "禁止删除系统关键路径") {
			t.Errorf("AuditReason does not match expected: %s", res.AuditReason)
		}
	})

	// 2. 测试 Dry-run 预演模式
	t.Run("Dry-run 校验放行不实际执行", func(t *testing.T) {
		req := ExecutionRequest{
			ExecutionID: "exec-002",
			Command:     "docker restart test-container",
			Timeout:     5 * time.Second,
			IsDryRun:    true,
		}
		res, err := sandbox.Execute(ctx, req)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if res.BlockedByAudit {
			t.Errorf("Expected BlockedByAudit=false, got true")
		}
		if res.ExitCode != 0 {
			t.Errorf("Expected ExitCode=0, got %d", res.ExitCode)
		}
		if !strings.Contains(res.Stdout, "[DRY-RUN]") {
			t.Errorf("Expected Dry-run flag in stdout: %s", res.Stdout)
		}
	})

	// 3. 测试安全探测命令实际执行
	t.Run("安全只读命令执行", func(t *testing.T) {
		req := ExecutionRequest{
			ExecutionID: "exec-003",
			Command:     "echo hello-ai-ops",
			Timeout:     5 * time.Second,
			IsDryRun:    false,
		}
		res, err := sandbox.Execute(ctx, req)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if res.BlockedByAudit {
			t.Errorf("Expected BlockedByAudit=false, got true (reason: %s)", res.AuditReason)
		}
		if res.ExitCode != 0 {
			t.Errorf("Expected ExitCode=0, got %d (stderr: %s)", res.ExitCode, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "hello-ai-ops") {
			t.Errorf("Stdout did not contain expected text: %s", res.Stdout)
		}
	})
}
