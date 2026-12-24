package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ops-core/pkg/guardrail"
	"ops-core/pkg/sandbox"
	"ops-core/pkg/sanitizer"
)

func newTestServer() *Server {
	auditor := guardrail.NewShellAuditor()
	sb := sandbox.NewSafeGuardSandbox(auditor)
	sn := sanitizer.NewSanitizer()
	return &Server{
		sandbox:   sb,
		sanitizer: sn,
		logger:    slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
}

func TestHealthz(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if body["status"] != "healthy" {
		t.Fatalf("expected status=healthy, got %q", body["status"])
	}
}

func TestExecuteEndpoint(t *testing.T) {
	srv := newTestServer()
	handler := srv.routes()

	cases := []struct {
		name        string
		payload     CommandReq
		wantBlocked bool
		wantLevel   string
	}{
		{
			name:        "dry_run_readonly",
			payload:     CommandReq{ExecutionID: "t-ro", Command: "echo ok", IsDryRun: true},
			wantBlocked: false,
			wantLevel:   "ReadOnly",
		},
		{
			name:        "blocked_rm_rf",
			payload:     CommandReq{ExecutionID: "t-blk", Command: "rm -rf /", IsDryRun: true},
			wantBlocked: true,
			wantLevel:   "Dangerous",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatalf("marshal error: %v", err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/execute", bytes.NewReader(raw))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			var resp CommandResp
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal error: %v", err)
			}
			if resp.ExecutionID != tc.payload.ExecutionID {
				t.Fatalf("execution_id mismatch: got %q", resp.ExecutionID)
			}
			if resp.BlockedByAudit != tc.wantBlocked {
				t.Fatalf("blocked_by_audit: want %v, got %v (reason=%q)", tc.wantBlocked, resp.BlockedByAudit, resp.AuditReason)
			}
			if resp.CommandLevel != tc.wantLevel {
				t.Fatalf("command_level: want %q, got %q", tc.wantLevel, resp.CommandLevel)
			}
			if resp.DetectedCommands == nil {
				t.Fatalf("expected non-nil detected_commands slice")
			}
		})
	}
}

func TestExecuteInvalidJSONAndRun(t *testing.T) {
	srv := newTestServer()
	handler := srv.routes()

	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/execute", strings.NewReader("{bad"))
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid json, got %d", badRec.Code)
	}

	raw, err := json.Marshal(CommandReq{ExecutionID: "t-run", Command: "echo hello", IsDryRun: false})
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/execute", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp CommandResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if resp.BlockedByAudit || resp.ExitCode != 0 {
		t.Fatalf("expected allowed exit=0, got blocked=%v exit=%d stderr=%q", resp.BlockedByAudit, resp.ExitCode, resp.Stderr)
	}
}

func TestSanitizeAndDesanitizeRoundTrip(t *testing.T) {
	srv := newTestServer()
	handler := srv.routes()

	for _, path := range []string{"/api/v1/sanitize", "/api/v1/desanitize"} {
		badReq := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{bad"))
		badRec := httptest.NewRecorder()
		handler.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400 on invalid json, got %d", path, badRec.Code)
		}
	}

	rawText := "connect db at 10.200.4.15 failed"
	sanReqBytes, _ := json.Marshal(SanitizeReq{SessionID: "sess-1", RawText: rawText})
	sanReq := httptest.NewRequest(http.MethodPost, "/api/v1/sanitize", bytes.NewReader(sanReqBytes))
	sanRec := httptest.NewRecorder()
	handler.ServeHTTP(sanRec, sanReq)
	if sanRec.Code != http.StatusOK {
		t.Fatalf("sanitize expected 200, got %d", sanRec.Code)
	}
	var sanResp SanitizeResp
	if err := json.Unmarshal(sanRec.Body.Bytes(), &sanResp); err != nil {
		t.Fatalf("unmarshal sanitize resp: %v", err)
	}
	if sanResp.MaskedCount < 1 || strings.Contains(sanResp.SanitizedText, "10.200.4.15") {
		t.Fatalf("expected IP masked, got count=%d text=%q", sanResp.MaskedCount, sanResp.SanitizedText)
	}

	desReqBytes, _ := json.Marshal(DesanitizeReq{SessionID: "sess-1", Text: sanResp.SanitizedText})
	desReq := httptest.NewRequest(http.MethodPost, "/api/v1/desanitize", bytes.NewReader(desReqBytes))
	desRec := httptest.NewRecorder()
	handler.ServeHTTP(desRec, desReq)
	if desRec.Code != http.StatusOK {
		t.Fatalf("desanitize expected 200, got %d", desRec.Code)
	}
	var desResp DesanitizeResp
	if err := json.Unmarshal(desRec.Body.Bytes(), &desResp); err != nil {
		t.Fatalf("unmarshal desanitize resp: %v", err)
	}
	if desResp.RestoredText != rawText {
		t.Fatalf("round-trip mismatch: want %q, got %q", rawText, desResp.RestoredText)
	}
}
