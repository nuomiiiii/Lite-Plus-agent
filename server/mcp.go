package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"github.com/nuomiiiii/lite-agent/terminal"
)

const (
	mcpOutputLimit        = 16 << 20
	maxConcurrentMCPExecs = 8
)

var mcpExecSem = make(chan struct{}, maxConcurrentMCPExecs)

type mcpRun struct {
	cancel  context.CancelFunc
	leaseID string
	expired bool
}

type mcpLeaseHold struct {
	deadline time.Time
	cancels  map[string]context.CancelFunc
}

const (
	mcpRevokeMemoryTTL = 2 * time.Hour
	mcpRevokeMemoryMax = 4096
	mcpCancelMemoryTTL = 30 * time.Minute
)

var (
	mcpRunMu     sync.Mutex
	mcpRuns      = map[string]*mcpRun{}
	mcpLeases    = map[string]*mcpLeaseHold{}
	mcpRevoked   = map[string]time.Time{}
	mcpCancelled = map[string]time.Time{}
)

func parseMCPDeadline(values ...string) time.Time {
	var earliest time.Time
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			parsed, err = time.Parse(time.RFC3339, value)
		}
		if err != nil || parsed.IsZero() {
			continue
		}
		if earliest.IsZero() || parsed.Before(earliest) {
			earliest = parsed.UTC()
		}
	}
	return earliest
}

func acceptMCPExec(params v2.MCPExecParams) (run bool, ack bool) {
	taskID := strings.TrimSpace(params.TaskID)
	if taskID == "" {
		taskID = strings.TrimSpace(params.OperationID)
	}
	if taskID == "" || strings.TrimSpace(params.Command) == "" {
		return false, false
	}
	if !pkg_flags.RemoteControlEnabled() {
		finishTask(taskID, "remote control is disabled.", -1)
		return false, true
	}
	startBy := parseMCPDeadline(params.ExecutionLeaseDeadline)
	if !startBy.IsZero() && !time.Now().UTC().Before(startBy) {
		finishTask(taskID, "MCP execution lease has expired", -1)
		return false, true
	}
	if mcpLeaseRevoked(params.LeaseID) {
		finishTask(taskID, "MCP execution lease has expired", -1)
		return false, true
	}
	if mcpOperationCancelled(taskID) {
		finishTask(taskID, "cancelled", 130)
		return false, true
	}
	return acceptTask(taskID)
}

func executeMCPExec(params v2.MCPExecParams) {
	taskID := strings.TrimSpace(params.TaskID)
	if taskID == "" {
		taskID = strings.TrimSpace(params.OperationID)
	}
	if !pkg_flags.RemoteControlEnabled() {
		finishTask(taskID, "remote control is disabled.", -1)
		return
	}
	if len(params.Command) > 64<<10 {
		finishTask(taskID, "Command is too long", -1)
		return
	}
	if rejectMCPRun(taskID, params.LeaseID) {
		return
	}
	select {
	case mcpExecSem <- struct{}{}:
		defer func() { <-mcpExecSem }()
	default:
		finishTask(taskID, "too many concurrent MCP exec tasks", -1)
		return
	}
	deadline := parseMCPDeadline(params.OperationDeadline, params.ExpiresAt)
	timeout := 5 * time.Minute
	if !deadline.IsZero() {
		remain := time.Until(deadline)
		if remain <= 0 {
			finishTask(taskID, "MCP execution deadline exceeded", -1)
			return
		}
		timeout = remain
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	registerMCPRun(taskID, params.LeaseID, cancel, parseMCPDeadline(params.ExecutionLeaseDeadline, params.OperationDeadline, params.ExpiresAt))
	defer func() {
		cancel()
		unregisterMCPRun(taskID)
	}()
	if ctx.Err() != nil {
		if mcpRunExpired(taskID) || mcpLeaseRevoked(params.LeaseID) {
			finishTask(taskID, "MCP execution lease has expired", 124)
			return
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			finishTask(taskID, "MCP execution deadline exceeded", 124)
			return
		}
		finishTask(taskID, "cancelled", 130)
		return
	}

	result, exitCode := runMCPCommand(ctx, params.Command, params.Cwd)
	if errors.Is(ctx.Err(), context.Canceled) {
		if mcpRunExpired(taskID) || mcpLeaseRevoked(params.LeaseID) {
			finishTask(taskID, "MCP execution lease has expired", 124)
			return
		}
		finishTask(taskID, "cancelled", 130)
		return
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		finishTask(taskID, "MCP execution deadline exceeded", 124)
		return
	}
	finishTask(taskID, result, exitCode)
}

func acceptMCPFile(params v2.MCPFileParams) (run bool, ack bool) {
	taskID := firstNonEmpty(params.TaskID, params.OperationID)
	if taskID == "" || len(bytes.TrimSpace(params.Request)) == 0 {
		return false, false
	}
	if !pkg_flags.RemoteControlEnabled() {
		finishTask(taskID, "remote control is disabled.", -1)
		return false, true
	}
	startBy := parseMCPDeadline(params.ExecutionLeaseDeadline, params.OperationDeadline, params.ExpiresAt)
	if !startBy.IsZero() && !time.Now().UTC().Before(startBy) {
		finishTask(taskID, "MCP file deadline exceeded", -1)
		return false, true
	}
	if mcpLeaseRevoked(params.LeaseID) {
		finishTask(taskID, "MCP execution lease has expired", -1)
		return false, true
	}
	if mcpOperationCancelled(taskID) {
		finishTask(taskID, "cancelled", 130)
		return false, true
	}
	return acceptTask(taskID)
}

func executeMCPFile(params v2.MCPFileParams) {
	taskID := firstNonEmpty(params.TaskID, params.OperationID)
	if taskID == "" {
		return
	}
	if !pkg_flags.RemoteControlEnabled() {
		finishTask(taskID, "remote control is disabled.", -1)
		return
	}
	payload := bytes.TrimSpace(params.Request)
	if len(payload) == 0 {
		finishTask(taskID, "invalid file request", -1)
		return
	}
	if rejectMCPRun(taskID, params.LeaseID) {
		return
	}
	select {
	case mcpExecSem <- struct{}{}:
		defer func() { <-mcpExecSem }()
	default:
		finishTask(taskID, "too many concurrent MCP exec tasks", -1)
		return
	}
	deadline := parseMCPDeadline(params.OperationDeadline, params.ExpiresAt)
	timeout := 45 * time.Second
	if !deadline.IsZero() {
		remain := time.Until(deadline)
		if remain <= 0 {
			finishTask(taskID, "MCP file deadline exceeded", -1)
			return
		}
		timeout = remain
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	registerMCPRun(taskID, params.LeaseID, cancel, parseMCPDeadline(params.ExecutionLeaseDeadline, params.OperationDeadline, params.ExpiresAt))
	defer func() {
		cancel()
		unregisterMCPRun(taskID)
	}()
	if finishMCPFileCtxErr(taskID, params.LeaseID, ctx.Err()) {
		return
	}
	result, err := terminal.ExecuteMCPFileForLease(ctx, params.LeaseID, payload)
	if finishMCPFileCtxErr(taskID, params.LeaseID, ctx.Err()) {
		return
	}
	if err != nil {
		finishTask(taskID, err.Error(), -1)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		finishTask(taskID, err.Error(), -1)
		return
	}
	finishTask(taskID, string(encoded), 0)
}

func finishMCPFileCtxErr(taskID, leaseID string, ctxErr error) bool {
	if ctxErr == nil {
		return false
	}
	if errors.Is(ctxErr, context.Canceled) {
		if mcpRunExpired(taskID) || mcpLeaseRevoked(leaseID) {
			finishTask(taskID, "MCP execution lease has expired", 124)
			return true
		}
		finishTask(taskID, "cancelled", 130)
		return true
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		finishTask(taskID, "MCP file deadline exceeded", 124)
		return true
	}
	finishTask(taskID, ctxErr.Error(), -1)
	return true
}

func cancelMCPOperation(operationID string) bool {
	operationID = strings.TrimSpace(operationID)
	if operationID == "" {
		return false
	}
	mcpRunMu.Lock()
	rememberCancelledLocked(operationID)
	run := mcpRuns[operationID]
	mcpRunMu.Unlock()
	if run == nil || run.cancel == nil {
		return true
	}
	run.cancel()
	return true
}

func renewMCPLease(leaseID string, deadline time.Time) {
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return
	}
	mcpRunMu.Lock()
	defer mcpRunMu.Unlock()
	if leaseRevokedLocked(leaseID) {
		return
	}
	hold := mcpLeases[leaseID]
	if hold == nil {
		return
	}
	if deadline.IsZero() {
		return
	}
	if hold.deadline.IsZero() || deadline.After(hold.deadline) {
		hold.deadline = deadline.UTC()
	}
}

func revokeMCPLease(leaseID string) {
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return
	}
	mcpRunMu.Lock()
	until := time.Now().UTC().Add(mcpRevokeMemoryTTL)
	if hold := mcpLeases[leaseID]; hold != nil && hold.deadline.After(until) {
		until = hold.deadline
	}
	rememberRevokedLocked(leaseID, until)
	mcpRunMu.Unlock()
	expireMCPLease(leaseID)
	terminal.CloseMCPFileSession(leaseID)
}

func rejectMCPRun(taskID, leaseID string) bool {
	if mcpLeaseRevoked(leaseID) {
		finishTask(taskID, "MCP execution lease has expired", -1)
		return true
	}
	if mcpOperationCancelled(taskID) {
		finishTask(taskID, "cancelled", 130)
		return true
	}
	return false
}

func registerMCPRun(taskID, leaseID string, cancel context.CancelFunc, leaseDeadline time.Time) {
	taskID = strings.TrimSpace(taskID)
	leaseID = strings.TrimSpace(leaseID)
	if taskID == "" || cancel == nil {
		return
	}
	mcpRunMu.Lock()
	if leaseRevokedLocked(leaseID) || operationCancelledLocked(taskID) {
		mcpRunMu.Unlock()
		cancel()
		return
	}
	mcpRuns[taskID] = &mcpRun{cancel: cancel, leaseID: leaseID}
	if leaseID != "" {
		hold := mcpLeases[leaseID]
		if hold == nil {
			hold = &mcpLeaseHold{cancels: map[string]context.CancelFunc{}}
			mcpLeases[leaseID] = hold
			go watchMCPLease(leaseID)
		}
		hold.cancels[taskID] = cancel
		if !leaseDeadline.IsZero() && (hold.deadline.IsZero() || leaseDeadline.After(hold.deadline)) {
			hold.deadline = leaseDeadline.UTC()
		}
	}
	mcpRunMu.Unlock()
}

func unregisterMCPRun(taskID string) {
	taskID = strings.TrimSpace(taskID)
	mcpRunMu.Lock()
	run := mcpRuns[taskID]
	delete(mcpRuns, taskID)
	if run != nil && run.leaseID != "" {
		if hold := mcpLeases[run.leaseID]; hold != nil {
			delete(hold.cancels, taskID)
		}
	}
	mcpRunMu.Unlock()
}

func mcpRunExpired(taskID string) bool {
	mcpRunMu.Lock()
	defer mcpRunMu.Unlock()
	run := mcpRuns[strings.TrimSpace(taskID)]
	return run != nil && run.expired
}

func watchMCPLease(leaseID string) {
	for {
		mcpRunMu.Lock()
		hold := mcpLeases[leaseID]
		if hold == nil || len(hold.cancels) == 0 {
			delete(mcpLeases, leaseID)
			mcpRunMu.Unlock()
			return
		}
		deadline := hold.deadline
		mcpRunMu.Unlock()
		if deadline.IsZero() {
			time.Sleep(time.Second)
			continue
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			expireMCPLease(leaseID)
			return
		}
		if remain > time.Second {
			remain = time.Second
		}
		time.Sleep(remain)
	}
}

func expireMCPLease(leaseID string) {
	mcpRunMu.Lock()
	hold := mcpLeases[leaseID]
	delete(mcpLeases, leaseID)
	var cancels []context.CancelFunc
	if hold != nil {
		for id, cancel := range hold.cancels {
			if run := mcpRuns[id]; run != nil {
				run.expired = true
			}
			if cancel != nil {
				cancels = append(cancels, cancel)
			}
		}
	}
	mcpRunMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func runMCPCommand(ctx context.Context, command, cwd string) (string, int) {
	return runManagedCommand(ctx, command, cwd, mcpOutputLimit, "")
}

func runManagedCommand(ctx context.Context, command, cwd string, outputLimit int, timeoutMessage string) (string, int) {
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if timeoutMessage != "" {
				return timeoutMessage, 124
			}
			return ctx.Err().Error(), 124
		}
		return "cancelled", 130
	}
	cmd, cleanup, err := buildTaskCommand(command)
	if err != nil {
		return err.Error(), -1
	}
	defer cleanup()
	if trimmed := strings.TrimSpace(cwd); trimmed != "" {
		validDir, dirErr := terminal.ValidateCommandWorkingDir(trimmed)
		if dirErr != nil {
			return dirErr.Error(), -1
		}
		cmd.Dir = validDir
	}
	setMCPSysProcAttr(cmd)

	stdout := newLimitedWriter(outputLimit)
	stderr := newLimitedWriter(outputLimit)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return err.Error(), -1
	}
	killTree, closeJob := startMCPProcessJob(cmd)
	defer closeJob()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	ctxEnded := false
	select {
	case <-ctx.Done():
		ctxEnded = true
		killTree()
		select {
		case waitErr = <-done:
		case <-time.After(5 * time.Second):
			waitErr = ctx.Err()
		}
		if ctx.Err() != nil && waitErr == nil {
			waitErr = ctx.Err()
		}
	case waitErr = <-done:
	}

	result := formatManagedCommandOutput(stdout, stderr, outputLimit)
	exitCode := 0
	if ctxErr := ctx.Err(); ctxErr != nil && (ctxEnded || waitErr != nil) {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			exitCode = 124
			msg := timeoutMessage
			if msg == "" {
				msg = ctxErr.Error()
			}
			result = appendErrorResult(result, msg)
		} else {
			exitCode = 130
			result = appendErrorResult(result, "cancelled")
		}
	} else if waitErr != nil {
		if errors.Is(waitErr, context.Canceled) {
			exitCode = 130
			result = appendErrorResult(result, "cancelled")
		} else if errors.Is(waitErr, context.DeadlineExceeded) {
			exitCode = 124
			msg := timeoutMessage
			if msg == "" {
				msg = waitErr.Error()
			}
			result = appendErrorResult(result, msg)
		} else if exitError, ok := waitErr.(*exec.ExitError); ok {
			exitCode = exitError.ExitCode()
		} else {
			result = appendErrorResult(result, waitErr.Error())
			exitCode = -1
		}
	}
	return result, exitCode
}

func formatManagedCommandOutput(stdout, stderr *limitedWriter, outputLimit int) string {
	result, truncated := stdout.decodedString()
	if stderr != nil && stderr.len() > 0 {
		stderrText, stderrTruncated := stderr.decodedString()
		if stderrTruncated {
			truncated = true
		}
		result = appendErrorResult(result, stderrText)
	}
	result = strings.ReplaceAll(result, "\r\n", "\n")
	if outputLimit > 0 && len(result) > outputLimit {
		result = string(trimIncompleteUTF8Suffix([]byte(result[:outputLimit])))
		truncated = true
	}
	if truncated {
		result += "\n[truncated]"
	}
	return result
}

type limitedWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedWriter(limit int) *limitedWriter {
	return &limitedWriter{limit: limit}
}

func (writer *limitedWriter) Write(p []byte) (int, error) {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.limit <= 0 {
		return len(p), nil
	}
	remain := writer.limit - writer.buf.Len()
	if remain <= 0 {
		writer.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		writer.truncated = true
		_, _ = writer.buf.Write(p[:remain])
		return len(p), nil
	}
	return writer.buf.Write(p)
}

func isIncompleteUTF8Sequence(tail []byte) bool {
	switch len(tail) {
	case 1:
		b0 := tail[0]
		return b0 >= 0xC2 && b0 <= 0xF4
	case 2:
		b0, b1 := tail[0], tail[1]
		switch {
		case b0 == 0xE0:
			return b1 >= 0xA0 && b1 <= 0xBF
		case b0 == 0xED:
			return b1 >= 0x80 && b1 <= 0x9F
		case (b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF):
			return b1 >= 0x80 && b1 <= 0xBF
		case b0 == 0xF0:
			return b1 >= 0x90 && b1 <= 0xBF
		case b0 >= 0xF1 && b0 <= 0xF3:
			return b1 >= 0x80 && b1 <= 0xBF
		case b0 == 0xF4:
			return b1 >= 0x80 && b1 <= 0x8F
		default:
			return false
		}
	case 3:
		b0, b1, b2 := tail[0], tail[1], tail[2]
		if b2 < 0x80 || b2 > 0xBF {
			return false
		}
		switch {
		case b0 == 0xF0:
			return b1 >= 0x90 && b1 <= 0xBF
		case b0 >= 0xF1 && b0 <= 0xF3:
			return b1 >= 0x80 && b1 <= 0xBF
		case b0 == 0xF4:
			return b1 >= 0x80 && b1 <= 0x8F
		default:
			return false
		}
	default:
		return false
	}
}

func trimIncompleteUTF8Suffix(b []byte) []byte {
	if utf8.Valid(b) {
		return b
	}
	// Trim at most 3 trailing bytes of a split UTF-8 rune, and only when the
	// trailing bytes form a genuine incomplete UTF-8 prefix following valid
	// UTF-8 so complete GBK/GB18030 characters are never dropped.
	for drop := 1; drop <= 3 && drop <= len(b); drop++ {
		tail := b[len(b)-drop:]
		if isIncompleteUTF8Sequence(tail) && utf8.Valid(b[:len(b)-drop]) {
			return b[:len(b)-drop]
		}
	}
	return b
}

func (writer *limitedWriter) snapshot() ([]byte, bool) {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return append([]byte(nil), writer.buf.Bytes()...), writer.truncated
}

func trimTruncatedUTF16LE(raw []byte) ([]byte, bool) {
	even := raw
	if len(even)%2 == 1 {
		even = even[:len(even)-1]
	}
	if len(even) >= 6 && looksLikeUTF16LE(even) {
		return even, true
	}
	if len(even) >= 8 {
		last := uint16(even[len(even)-2]) | uint16(even[len(even)-1])<<8
		if last >= 0xD800 && last <= 0xDBFF && looksLikeUTF16LE(even[:len(even)-2]) {
			return even[:len(even)-2], true
		}
	}
	return raw, false
}

func (writer *limitedWriter) decodedString() (string, bool) {
	raw, truncated := writer.snapshot()
	if !truncated {
		return decodeCommandOutput(raw), false
	}
	if trimmed, ok := trimTruncatedUTF16LE(raw); ok {
		raw = trimmed
	} else if !utf8.Valid(raw) {
		if trimmed := trimIncompleteUTF8Suffix(raw); utf8.Valid(trimmed) {
			raw = trimmed
		}
	}
	decoded := decodeCommandOutput(raw)
	decoded = strings.TrimRight(decoded, string(utf8.RuneError))
	return decoded, true
}

func (writer *limitedWriter) len() int {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	return writer.buf.Len()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func mcpLeaseRevoked(leaseID string) bool {
	mcpRunMu.Lock()
	defer mcpRunMu.Unlock()
	return leaseRevokedLocked(leaseID)
}

func mcpOperationCancelled(taskID string) bool {
	mcpRunMu.Lock()
	defer mcpRunMu.Unlock()
	return operationCancelledLocked(taskID)
}

func rememberRevokedLocked(leaseID string, until time.Time) {
	pruneRevokedLocked(time.Now().UTC())
	if leaseID == "" {
		return
	}
	if until.IsZero() {
		until = time.Now().UTC().Add(mcpRevokeMemoryTTL)
	}
	mcpRevoked[leaseID] = until
	for len(mcpRevoked) > mcpRevokeMemoryMax {
		var oldest string
		var when time.Time
		for id, expiry := range mcpRevoked {
			if oldest == "" || expiry.Before(when) {
				oldest = id
				when = expiry
			}
		}
		delete(mcpRevoked, oldest)
	}
}

func rememberCancelledLocked(taskID string) {
	now := time.Now().UTC()
	for id, until := range mcpCancelled {
		if !until.After(now) {
			delete(mcpCancelled, id)
		}
	}
	if taskID == "" {
		return
	}
	mcpCancelled[taskID] = now.Add(mcpCancelMemoryTTL)
}

func leaseRevokedLocked(leaseID string) bool {
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return false
	}
	until, ok := mcpRevoked[leaseID]
	if !ok {
		return false
	}
	if !until.After(time.Now().UTC()) {
		delete(mcpRevoked, leaseID)
		return false
	}
	return true
}

func operationCancelledLocked(taskID string) bool {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return false
	}
	until, ok := mcpCancelled[taskID]
	if !ok {
		return false
	}
	if !until.After(time.Now().UTC()) {
		delete(mcpCancelled, taskID)
		return false
	}
	return true
}

func pruneRevokedLocked(now time.Time) {
	for id, until := range mcpRevoked {
		if !until.After(now) {
			delete(mcpRevoked, id)
		}
	}
}

var _ io.Writer = (*limitedWriter)(nil)
