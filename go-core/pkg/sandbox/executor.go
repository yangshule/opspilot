package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"time"

	"ops-core/pkg/guardrail"
)

// ExecutionRequest 命令执行请求
type ExecutionRequest struct {
	ExecutionID string
	Command     string
	Timeout     time.Duration
	IsDryRun    bool
	WorkDir     string
}

// ExecutionResult 命令执行结果
type ExecutionResult struct {
	ExecutionID      string
	ExitCode         int
	Stdout           string
	Stderr           string
	Duration         time.Duration
	BlockedByAudit   bool
	AuditReason      string
	CommandLevel     guardrail.CommandLevel
	DetectedCommands []string
}

// Executor 沙箱执行器抽象接口
type Executor interface {
	Execute(ctx context.Context, req ExecutionRequest) (*ExecutionResult, error)
}

// SafeGuardSandbox 带 AST 语法安全守门员的受限沙箱执行器
type SafeGuardSandbox struct {
	auditor *guardrail.ShellAuditor
}

// NewSafeGuardSandbox 初始化执行器
func NewSafeGuardSandbox(auditor *guardrail.ShellAuditor) *SafeGuardSandbox {
	if auditor == nil {
		auditor = guardrail.NewShellAuditor()
	}
	return &SafeGuardSandbox{
		auditor: auditor,
	}
}

// Execute 执行流程：AST 安全审计 -> Dry-run 判断 -> 超时控制执行
func (s *SafeGuardSandbox) Execute(ctx context.Context, req ExecutionRequest) (*ExecutionResult, error) {
	startTime := time.Now()

	// 1. AST 静态语法与黑白名单审计
	auditRes := s.auditor.AuditCommand(req.Command)
	if !auditRes.Allowed {
		return &ExecutionResult{
			ExecutionID:      req.ExecutionID,
			ExitCode:         126, // Command invoked cannot execute
			BlockedByAudit:   true,
			AuditReason:      auditRes.Reason,
			CommandLevel:     auditRes.Level,
			DetectedCommands: auditRes.DetectedCommands,
			Duration:         time.Since(startTime),
		}, nil
	}

	// 2. 如果是 Dry-run 预演模式，仅返回审计放行结果，不产生系统副作用
	if req.IsDryRun {
		return &ExecutionResult{
			ExecutionID:      req.ExecutionID,
			ExitCode:         0,
			Stdout:           fmt.Sprintf("[DRY-RUN] 命令安全审计通过 (Level: %s), 涉及指令: %v", auditRes.Level, auditRes.DetectedCommands),
			BlockedByAudit:   false,
			AuditReason:      "Dry-run 校验通过",
			CommandLevel:     auditRes.Level,
			DetectedCommands: auditRes.DetectedCommands,
			Duration:         time.Since(startTime),
		}, nil
	}

	// 3. 超时上下文绑定
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 4. 只读/受控环境执行（开发环境兜底防护：只允许 LevelReadOnly 和显式放行执行）
	var cmd *exec.Cmd
	// 跨平台适配：Windows 使用 cmd，Linux/Unix 使用 sh
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(execCtx, "cmd", "/C", req.Command)
	} else {
		cmd = exec.CommandContext(execCtx, "sh", "-c", req.Command)
	}
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	duration := time.Since(startTime)

	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
			stderrBuf.WriteString(fmt.Sprintf("\n执行调度异常: %v", err))
		}
	}

	return &ExecutionResult{
		ExecutionID:      req.ExecutionID,
		ExitCode:         exitCode,
		Stdout:           stdoutBuf.String(),
		Stderr:           stderrBuf.String(),
		Duration:         duration,
		BlockedByAudit:   false,
		AuditReason:      "安全审计通过并执行完成",
		CommandLevel:     auditRes.Level,
		DetectedCommands: auditRes.DetectedCommands,
	}, nil
}
