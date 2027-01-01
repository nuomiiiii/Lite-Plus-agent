package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"github.com/nuomiiiii/lite-agent/terminal"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
)

func TestParseMCPDeadlineUsesEarliestValue(t *testing.T) {
	lease := time.Now().UTC().Add(15 * time.Second).Format(time.RFC3339Nano)
	operation := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339Nano)
	got := parseMCPDeadline(lease, operation)
	want, err := time.Parse(time.RFC3339Nano, lease)
	if err != nil {
		t.Fatal(err)
	}
	if got.IsZero() || !got.Equal(want) {
		t.Fatalf("deadline = %v, want %v", got, want)
	}
}

func TestMCPExecContextUsesOperationDeadline(t *testing.T) {
	lease := time.Now().UTC().Add(15 * time.Second).Format(time.RFC3339Nano)
	operation := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339Nano)
	params := v2.MCPExecParams{
		ExecutionLeaseDeadline: lease,
		OperationDeadline:      operation,
	}
	got := parseMCPDeadline(params.OperationDeadline, params.ExpiresAt)
	want, err := time.Parse(time.RFC3339Nano, operation)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Fatalf("run deadline = %v, want operation deadline %v", got, want)
	}
}

func TestLimitedWriterDrainsAfterCap(t *testing.T) {
	writer := newLimitedWriter(8)
	n, err := writer.Write([]byte("abcdefghijklmnop"))
	if err != nil {
		t.Fatal(err)
	}
	if n != 16 {
		t.Fatalf("wrote %d, want 16 so the pipe keeps draining", n)
	}
	got, truncated := writer.decodedString()
	if !truncated || got != "abcdefgh" {
		t.Fatalf("decodedString = (%q, %v), want (%q, true)", got, truncated, "abcdefgh")
	}
	formatted := formatManagedCommandOutput(writer, nil, 8)
	if formatted != "abcdefgh\n[truncated]" {
		t.Fatalf("formatted = %q, want %q", formatted, "abcdefgh\n[truncated]")
	}
}

func TestLimitedWriterPreservesGB18030OnTruncation(t *testing.T) {
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("中文输出测试内容"))
	if err != nil {
		t.Fatal(err)
	}
	// Slice in the middle of a 2-byte GB18030 character.
	writer := newLimitedWriter(9)
	if _, err := writer.Write(encoded); err != nil {
		t.Fatal(err)
	}
	got, truncated := writer.decodedString()
	if !truncated || got != "中文输出" {
		t.Fatalf("GB18030 truncated output = (%q, %v), want (%q, true)", got, truncated, "中文输出")
	}
}

func TestLimitedWriterPreservesCompleteTrailingGB18030AfterASCII(t *testing.T) {
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("abc中文"))
	if err != nil {
		t.Fatal(err)
	}
	// Limit 5 lands cleanly after "abc" (3 bytes) + complete 2-byte GB18030 "中" (0xD6 0xD0).
	w1 := newLimitedWriter(5)
	if _, err := w1.Write(encoded); err != nil {
		t.Fatal(err)
	}
	got, truncated := w1.decodedString()
	if !truncated || got != "abc中" {
		t.Fatalf("ASCII+GB18030 output = (%q, %v), want (%q, true)", got, truncated, "abc中")
	}

	// Limit 6 lands on "abc" + "中" + first byte of "文": "abc中" must remain intact.
	w2 := newLimitedWriter(6)
	if _, err := w2.Write(encoded); err != nil {
		t.Fatal(err)
	}
	got, truncated = w2.decodedString()
	if !truncated || got != "abc中" {
		t.Fatalf("ASCII+GB18030 split-next output = (%q, %v), want (%q, true)", got, truncated, "abc中")
	}

	// UTF-8 CJK split at 1 or 2 bytes into a 3-byte rune must still trim cleanly without mojibake.
	utf8Raw := []byte("abc中文")
	for _, limit := range []int{4, 5} {
		w := newLimitedWriter(limit)
		if _, err := w.Write(utf8Raw); err != nil {
			t.Fatal(err)
		}
		got, truncated := w.decodedString()
		if !truncated || got != "abc" {
			t.Fatalf("UTF-8 CJK limit=%d output = (%q, %v), want (%q, true)", limit, got, truncated, "abc")
		}
	}
}

func TestLimitedWriterTrimsTruncatedBOMLessUTF16LEOrphanHighSurrogate(t *testing.T) {
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte("OK 😀\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	// Layout (bytes): 'O'(0..1), 'K'(2..3), ' '(4..5), high surrogate 0xD83D(6..7), low surrogate 0xDE00(8..9), '\r'(10..11), '\n'(12..13).
	cases := []struct {
		name  string
		limit int
		want  string
	}{
		{name: "odd split inside high surrogate", limit: 7, want: "OK "},
		{name: "even split after orphan high surrogate", limit: 8, want: "OK "},
		{name: "odd split inside low surrogate", limit: 9, want: "OK "},
		{name: "even split after complete surrogate pair", limit: 10, want: "OK 😀"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newLimitedWriter(tc.limit)
			if _, err := w.Write(encoded); err != nil {
				t.Fatal(err)
			}
			got, truncated := w.decodedString()
			if !truncated || got != tc.want {
				t.Fatalf("limit=%d decodedString = (%q, %v), want (%q, true)", tc.limit, got, truncated, tc.want)
			}
		})
	}

	// Plain UTF-8 / non-UTF-16LE bytes ending with 0x3D 0xD8 must NOT be mistaken for UTF-16LE.
	nonUTF16 := []byte("abcdef\x3d\xd8extra")
	w := newLimitedWriter(8)
	if _, err := w.Write(nonUTF16); err != nil {
		t.Fatal(err)
	}
	if _, ok := trimTruncatedUTF16LE(nonUTF16[:8]); ok {
		t.Fatal("non-UTF-16LE buffer ending in 0x3D 0xD8 was misclassified as UTF-16LE")
	}
}

func TestFormatManagedCommandOutputAvoidsBisectingOrDoublingTruncatedMarker(t *testing.T) {
	// CRLF shrinkage after limitedWriter truncation must NOT bisect "\n[truncated]".
	stdout := newLimitedWriter(10)
	if _, err := stdout.Write([]byte("a\r\nb\r\nc\r\nd\r\ne")); err != nil {
		t.Fatal(err)
	}
	got := formatManagedCommandOutput(stdout, nil, 10)
	if got != "a\nb\nc\nd\n[truncated]" {
		t.Fatalf("CRLF truncated output = %q, want %q", got, "a\nb\nc\nd\n[truncated]")
	}
	if strings.Count(got, "[truncated]") != 1 {
		t.Fatalf("expected single truncated marker, got %q", got)
	}

	// UTF-8 CJK at exact boundary + 1 and + 2 byte boundaries.
	for _, limit := range []int{9, 10, 11} {
		w := newLimitedWriter(limit)
		if _, err := w.Write([]byte("中文测试内容")); err != nil {
			t.Fatal(err)
		}
		out := formatManagedCommandOutput(w, nil, limit)
		if out != "中文测\n[truncated]" {
			t.Fatalf("UTF-8 CJK limit=%d formatted = %q, want %q", limit, out, "中文测\n[truncated]")
		}
		if !utf8.ValidString(out) || strings.Count(out, "[truncated]") != 1 {
			t.Fatalf("invalid UTF-8 or duplicate marker for limit=%d: %q", limit, out)
		}
	}

	// Combined stdout + stderr exceeding outputLimit emits marker once and stays UTF-8 valid.
	outW := newLimitedWriter(10)
	errW := newLimitedWriter(10)
	_, _ = outW.Write([]byte("中文"))     // 6 bytes
	_, _ = errW.Write([]byte("测试内容")) // 12 bytes -> truncated to 9 bytes "测试内"
	combined := formatManagedCommandOutput(outW, errW, 10)
	if combined != "中文\n测\n[truncated]" {
		t.Fatalf("combined truncated output = %q, want %q", combined, "中文\n测\n[truncated]")
	}
	if !utf8.ValidString(combined) || strings.Count(combined, "[truncated]") != 1 {
		t.Fatalf("combined output invalid or duplicated marker: %q", combined)
	}
}

func TestRunManagedCommandTimeoutAndCancelExitCodes(t *testing.T) {
	sleepCmd := "sleep 10"
	if runtime.GOOS == "windows" {
		sleepCmd = "Start-Sleep -Seconds 10"
	}

	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer timeoutCancel()
	result, exitCode := runManagedCommand(timeoutCtx, sleepCmd, "", 4096, "task timed out")
	if exitCode != 124 {
		t.Fatalf("timed-out exitCode = %d, want 124 (result=%q)", exitCode, result)
	}
	if !strings.Contains(result, "task timed out") {
		t.Fatalf("timed-out result = %q, want substring %q", result, "task timed out")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(250 * time.Millisecond)
		cancel()
	}()
	cancelResult, cancelCode := runManagedCommand(cancelCtx, sleepCmd, "", 4096, "task timed out")
	if cancelCode != 130 {
		t.Fatalf("cancelled exitCode = %d, want 130 (result=%q)", cancelCode, cancelResult)
	}
	if !strings.Contains(cancelResult, "cancelled") {
		t.Fatalf("cancelled result = %q, want substring %q", cancelResult, "cancelled")
	}
}

func TestExecuteMCPFileLeaseRevocationRaceReportsLeaseExpired(t *testing.T) {
	origRemote := pkg_flags.GlobalConfig.RemoteControlEnabled
	pkg_flags.GlobalConfig.RemoteControlEnabled = true
	t.Cleanup(func() { pkg_flags.GlobalConfig.RemoteControlEnabled = origRemote })

	var mu sync.Mutex
	results := map[string]struct {
		result   string
		exitCode int
	}{}
	stubTaskUploads(t, func(taskID, result string, exitCode int, _ time.Time, _ string) bool {
		mu.Lock()
		results[taskID] = struct {
			result   string
			exitCode int
		}{result: result, exitCode: exitCode}
		mu.Unlock()
		return true
	})

	// 1) Direct race: lease revoked after rejectMCPRun and before registerMCPRun,
	// so mcpRuns[taskID] was never populated when ctx was cancelled.
	const raceLease = "ls_file_revoke_race"
	revokeMCPLease(raceLease)
	t.Cleanup(func() {
		mcpRunMu.Lock()
		delete(mcpRevoked, raceLease)
		mcpRunMu.Unlock()
	})
	if !finishMCPFileCtxErr("op_file_race", raceLease, context.Canceled) {
		t.Fatal("finishMCPFileCtxErr returned false for context.Canceled")
	}
	mu.Lock()
	raceGot := results["op_file_race"]
	mu.Unlock()
	if raceGot.exitCode != 124 || raceGot.result != "MCP execution lease has expired" {
		t.Fatalf("race finish = %+v, want {MCP execution lease has expired 124}", raceGot)
	}

	// 2) End-to-end executeMCPFile: active out-of-order upload chunk cancelled by revokeMCPLease.
	const liveLease = "ls_file_revoke_live"
	t.Cleanup(func() {
		terminal.CloseMCPFileSession(liveLease)
		mcpRunMu.Lock()
		delete(mcpRevoked, liveLease)
		mcpRunMu.Unlock()
	})
	target := filepath.Join(t.TempDir(), "upload.bin")
	startPayload, _ := json.Marshal(map[string]any{
		"type":      "file.upload.start",
		"id":        "start",
		"path":      target,
		"size":      6,
		"overwrite": true,
	})
	executeMCPFile(v2.MCPFileParams{
		TaskID:    "op_file_start",
		LeaseID:   liveLease,
		Request:   startPayload,
		ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	})
	mu.Lock()
	startRes := results["op_file_start"]
	mu.Unlock()
	if startRes.exitCode != 0 {
		t.Fatalf("upload start failed: %+v", startRes)
	}
	var parsed struct {
		Data struct {
			UploadID string `json:"upload_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(startRes.result), &parsed); err != nil || parsed.Data.UploadID == "" {
		t.Fatalf("unexpected upload start result: %q (%v)", startRes.result, err)
	}

	chunkPayload, _ := json.Marshal(map[string]any{
		"type":      "file.upload.chunk",
		"id":        "late_chunk",
		"upload_id": parsed.Data.UploadID,
		"offset":    3,
		"data":      base64.StdEncoding.EncodeToString([]byte("xyz")),
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		executeMCPFile(v2.MCPFileParams{
			TaskID:    "op_file_chunk_revoked",
			LeaseID:   liveLease,
			Request:   chunkPayload,
			ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mcpRunMu.Lock()
		_, registered := mcpRuns["op_file_chunk_revoked"]
		mcpRunMu.Unlock()
		if registered {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	revokeMCPLease(liveLease)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("executeMCPFile did not terminate after lease revocation")
	}

	mu.Lock()
	liveGot := results["op_file_chunk_revoked"]
	mu.Unlock()
	if liveGot.exitCode != 124 || liveGot.result != "MCP execution lease has expired" {
		t.Fatalf("live revoke finish = %+v, want {MCP execution lease has expired 124}", liveGot)
	}
}

func TestRenewMCPLeaseExtendsHold(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	registerMCPRun("op_renew", "ls_renew", cancel, time.Now().UTC().Add(time.Minute))
	t.Cleanup(func() {
		unregisterMCPRun("op_renew")
		expireMCPLease("ls_renew")
	})
	later := time.Now().UTC().Add(2 * time.Minute)
	renewMCPLease("ls_renew", later)
	mcpRunMu.Lock()
	hold := mcpLeases["ls_renew"]
	deadline := time.Time{}
	if hold != nil {
		deadline = hold.deadline
	}
	mcpRunMu.Unlock()
	if deadline.Before(later.Add(-time.Second)) {
		t.Fatalf("lease deadline = %v, want around %v", deadline, later)
	}
}

func TestRevokeMCPLeaseCancelsRun(t *testing.T) {
	var cancelled atomic.Bool
	_, cancel := context.WithCancel(context.Background())
	registerMCPRun("op_revoke", "ls_revoke", func() {
		cancelled.Store(true)
		cancel()
	}, time.Now().UTC().Add(time.Minute))
	t.Cleanup(func() {
		unregisterMCPRun("op_revoke")
	})
	revokeMCPLease("ls_revoke")
	if !cancelled.Load() {
		t.Fatal("revoke did not cancel the running operation")
	}
}

func TestRevokeMCPLeaseRejectsLaterRegister(t *testing.T) {
	var cancelled atomic.Bool
	revokeMCPLease("ls_poison")
	t.Cleanup(func() {
		mcpRunMu.Lock()
		delete(mcpRevoked, "ls_poison")
		delete(mcpRuns, "op_late")
		mcpRunMu.Unlock()
	})
	_, cancel := context.WithCancel(context.Background())
	registerMCPRun("op_late", "ls_poison", func() {
		cancelled.Store(true)
		cancel()
	}, time.Now().UTC().Add(time.Hour))
	mcpRunMu.Lock()
	_, exists := mcpRuns["op_late"]
	mcpRunMu.Unlock()
	if exists {
		t.Fatal("revoked lease should not accept a new run")
	}
	if !cancelled.Load() {
		t.Fatal("register after revoke should cancel the new context")
	}
	run, ack := acceptMCPFile(v2.MCPFileParams{
		TaskID:  "op_late_file",
		LeaseID: "ls_poison",
		Request: []byte(`{"type":"file.write","id":"w","path":"/tmp/x","content":"x"}`),
	})
	if run || !ack {
		t.Fatalf("accept after revoke run=%v ack=%v", run, ack)
	}
}

func TestCancelBeforeRegisterRejectsLaterRun(t *testing.T) {
	var cancelled atomic.Bool
	cancelMCPOperation("op_cancel_first")
	t.Cleanup(func() {
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_cancel_first")
		delete(mcpRuns, "op_cancel_first")
		mcpRunMu.Unlock()
	})
	_, cancel := context.WithCancel(context.Background())
	registerMCPRun("op_cancel_first", "ls_cancel_first", func() {
		cancelled.Store(true)
		cancel()
	}, time.Now().UTC().Add(time.Hour))
	mcpRunMu.Lock()
	_, exists := mcpRuns["op_cancel_first"]
	mcpRunMu.Unlock()
	if exists {
		t.Fatal("cancelled operation should not register later")
	}
	if !cancelled.Load() {
		t.Fatal("register after cancel should cancel the new context")
	}
}
