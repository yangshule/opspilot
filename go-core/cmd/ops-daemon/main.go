// Package main implements the OpsPilot security daemon (:50051 HTTP JSON).
// Contract source of truth: proto/ops_service.proto (OpsSecurityService).
// Routes: POST /api/v1/execute, /api/v1/sanitize, /api/v1/desanitize; GET /healthz.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ops-core/pkg/guardrail"
	"ops-core/pkg/sandbox"
	"ops-core/pkg/sanitizer"
)

type Server struct {
	sandbox   *sandbox.SafeGuardSandbox
	sanitizer *sanitizer.Sanitizer
	logger    *slog.Logger
}

type CommandReq struct {
	ExecutionID string `json:"execution_id"`
	Command     string `json:"command"`
	TimeoutSec  int    `json:"timeout_seconds"`
	IsDryRun    bool   `json:"is_dry_run"`
	WorkDir     string `json:"work_dir"`
}

type CommandResp struct {
	ExecutionID      string `json:"execution_id"`
	ExitCode         int    `json:"exit_code"`
	Stdout           string `json:"stdout"`
	Stderr           string `json:"stderr"`
	DurationMs       int64  `json:"duration_ms"`
	BlockedByAudit   bool   `json:"blocked_by_audit"`
	AuditReason      string `json:"audit_reason"`
	CommandLevel     string `json:"command_level"`
	DetectedCommands []string `json:"detected_commands"`
}

type SanitizeReq struct {
	SessionID string `json:"session_id"`
	RawText   string `json:"raw_text"`
}

type SanitizeResp struct {
	SessionID     string `json:"session_id"`
	SanitizedText string `json:"sanitized_text"`
	MaskedCount   int    `json:"masked_count"`
}

type DesanitizeReq struct {
	SessionID string `json:"session_id"`
	Text      string `json:"text"`
}

type DesanitizeResp struct {
	RestoredText string `json:"restored_text"`
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/execute", s.handleExecute)
	mux.HandleFunc("POST /api/v1/sanitize", s.handleSanitize)
	mux.HandleFunc("POST /api/v1/desanitize", s.handleDesanitize)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(`{"status":"healthy"}`)); err != nil {
		s.logger.Error("Failed to write health response", "err", err)
	}
}

func main() {
	port := flag.Int("port", 50051, "HTTP/RPC listen port")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	auditor := guardrail.NewShellAuditor()
	sb := sandbox.NewSafeGuardSandbox(auditor)
	sn := sanitizer.NewSanitizer()

	srv := &Server{
		sandbox:   sb,
		sanitizer: sn,
		logger:    logger,
	}

	httpServer := &http.Server{
		Addr:         fmt.Sprintf(":%d", *port),
		Handler:      srv.routes(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 60 * time.Second,
	}

	go func() {
		logger.Info("Ops-Daemon starting", "port", *port)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("Ops-Daemon failed to start", "err", err)
			os.Exit(1)
		}
	}()

	// 优雅关闭监听
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("Shutting down Ops-Daemon...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("Forced shutdown error", "err", err)
	}
	logger.Info("Ops-Daemon stopped cleanly.")
}

func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request) {
	var req CommandReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid JSON body: %v", err), http.StatusBadRequest)
		return
	}

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if req.TimeoutSec <= 0 {
		timeout = 30 * time.Second
	}

	execRes, err := s.sandbox.Execute(r.Context(), sandbox.ExecutionRequest{
		ExecutionID: req.ExecutionID,
		Command:     req.Command,
		Timeout:     timeout,
		IsDryRun:    req.IsDryRun,
		WorkDir:     req.WorkDir,
	})

	if err != nil {
		http.Error(w, fmt.Sprintf("Execution scheduling error: %v", err), http.StatusInternalServerError)
		return
	}

	resp := CommandResp{
		ExecutionID:      execRes.ExecutionID,
		ExitCode:         execRes.ExitCode,
		Stdout:           execRes.Stdout,
		Stderr:           execRes.Stderr,
		DurationMs:       execRes.Duration.Milliseconds(),
		BlockedByAudit:   execRes.BlockedByAudit,
		AuditReason:      execRes.AuditReason,
		CommandLevel:     execRes.CommandLevel.String(),
		DetectedCommands: execRes.DetectedCommands,
	}
	if resp.DetectedCommands == nil {
		resp.DetectedCommands = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error("Failed to encode execute response", "err", err)
	}
}

func (s *Server) handleSanitize(w http.ResponseWriter, r *http.Request) {
	var req SanitizeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid JSON body: %v", err), http.StatusBadRequest)
		return
	}

	sanitized, count := s.sanitizer.Sanitize(req.SessionID, req.RawText)
	resp := SanitizeResp{
		SessionID:     req.SessionID,
		SanitizedText: sanitized,
		MaskedCount:   count,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error("Failed to encode sanitize response", "err", err)
	}
}

func (s *Server) handleDesanitize(w http.ResponseWriter, r *http.Request) {
	var req DesanitizeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("Invalid JSON body: %v", err), http.StatusBadRequest)
		return
	}

	restored := s.sanitizer.Desanitize(req.SessionID, req.Text)
	resp := DesanitizeResp{
		RestoredText: restored,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.logger.Error("Failed to encode desanitize response", "err", err)
	}
}
