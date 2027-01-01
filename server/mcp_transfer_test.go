package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"github.com/nuomiiiii/lite-agent/terminal"
)

func setupMCPTransferTestEnv(t *testing.T, server *httptest.Server) {
	t.Helper()
	oldEndpoint := flags.Endpoint
	oldToken := flags.Token
	oldCFID := flags.CFAccessClientID
	oldCFSecret := flags.CFAccessClientSecret
	oldRemote := pkg_flags.GlobalConfig.RemoteControlEnabled
	oldRetry := mcpTransferRetryBaseDelay
	oldClientFn := mcpTransferHTTPClientFn

	flags.Endpoint = server.URL
	flags.Token = "agent-test-token"
	flags.CFAccessClientID = "cf-id"
	flags.CFAccessClientSecret = "cf-secret"
	pkg_flags.GlobalConfig.RemoteControlEnabled = true
	mcpTransferRetryBaseDelay = 5 * time.Millisecond
	mcpTransferHTTPClientFn = func(timeout time.Duration) *http.Client {
		return &http.Client{
			Transport: server.Client().Transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	t.Cleanup(func() {
		flags.Endpoint = oldEndpoint
		flags.Token = oldToken
		flags.CFAccessClientID = oldCFID
		flags.CFAccessClientSecret = oldCFSecret
		pkg_flags.GlobalConfig.RemoteControlEnabled = oldRemote
		mcpTransferRetryBaseDelay = oldRetry
		mcpTransferHTTPClientFn = oldClientFn

		mcpTransferMu.Lock()
		mcpActiveTransfers = map[string]struct{}{}
		mcpFinishedTransfers = map[string]time.Time{}
		mcpTransferMu.Unlock()
	})
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func assertAgentTransferAuthHeaders(t *testing.T, r *http.Request, wantTicket string) {
	t.Helper()
	if got := r.Header.Get("Authorization"); got != "Bearer agent-test-token" {
		t.Errorf("Authorization = %q, want Bearer agent-test-token", got)
	}
	if got := r.Header.Get("CF-Access-Client-Id"); got != "cf-id" {
		t.Errorf("CF-Access-Client-Id = %q, want cf-id", got)
	}
	if got := r.Header.Get("CF-Access-Client-Secret"); got != "cf-secret" {
		t.Errorf("CF-Access-Client-Secret = %q, want cf-secret", got)
	}
	if got := r.Header.Get("X-Lite-Transfer-Ticket"); got != wantTicket {
		t.Errorf("X-Lite-Transfer-Ticket = %q, want %q", got, wantTicket)
	}
}

func TestMCPTransferUploadMultiChunkOverwriteAndPartialResume(t *testing.T) {
	payload := bytes.Repeat([]byte("Lite-MCP-Upload-Chunk-Payload-0123456789!"), 400) // ~16.4 KiB
	wantSHA := sha256Hex(payload)
	const (
		transferID = "tr_0123456789abcdef01234567"
		ticket     = "mca_upload_ticket_1"
	)

	var (
		mu             sync.Mutex
		getCalls       int
		failed503Once  bool
		truncatedOnce  bool
		completeCalled bool
		completeSize   int64
		completeSHA    string
		failCalled     bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertAgentTransferAuthHeaders(t, r, ticket)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/clients/transfers/"+transferID+"/chunks":
			mu.Lock()
			getCalls++
			call := getCalls
			mu.Unlock()
			offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
			if err != nil {
				http.Error(w, "bad offset", http.StatusBadRequest)
				return
			}
			length, err := strconv.ParseInt(r.URL.Query().Get("length"), 10, 64)
			if err != nil {
				http.Error(w, "bad length", http.StatusBadRequest)
				return
			}
			if call == 2 && !failed503Once {
				mu.Lock()
				failed503Once = true
				mu.Unlock()
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"temporary upstream error"}`))
				return
			}
			end := offset + length
			if end > int64(len(payload)) {
				end = int64(len(payload))
			}
			chunk := payload[offset:end]
			w.Header().Set("X-Lite-Transfer-Size", strconv.Itoa(len(payload)))
			w.Header().Set("X-Lite-Transfer-Offset", strconv.FormatInt(offset, 10))
			w.Header().Set("X-Lite-Transfer-EOF", strconv.FormatBool(end >= int64(len(payload))))

			// Simulate mid-stream disconnect on one chunk to verify partial resume + SHA continuity.
			if call == 3 && !truncatedOnce && len(chunk) > 200 {
				mu.Lock()
				truncatedOnce = true
				mu.Unlock()
				hj, ok := w.(http.Hijacker)
				if ok {
					w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(chunk[:123])
					if f, ok := w.(http.Flusher); ok {
						f.Flush()
					}
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
					return
				}
			}

			w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(chunk)

		case r.Method == http.MethodPost && r.URL.Path == "/api/clients/transfers/"+transferID+"/complete":
			var body struct {
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			completeCalled = true
			completeSize = body.Size
			completeSHA = body.SHA256
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/clients/transfers/"+transferID+"/fail":
			mu.Lock()
			failCalled = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "dest.bin")
	if err := os.WriteFile(target, []byte("old-content"), 0o640); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	params := v2.MCPTransferParams{
		TaskID:                 "op_upload_1",
		TransferID:             transferID,
		LeaseID:                "ls_upload_1",
		OperationID:            "op_upload_1",
		Direction:              "upload",
		Path:                   target,
		Size:                   int64(len(payload)),
		Overwrite:              true,
		ExpectedSHA256:         wantSHA,
		ChunkBytes:             4096,
		AgentTicket:            ticket,
		ExpiresAt:              now.Add(5 * time.Minute).Format(time.RFC3339Nano),
		OperationDeadline:      now.Add(3 * time.Minute).Format(time.RFC3339Nano),
		ExecutionLeaseDeadline: now.Add(30 * time.Second).Format(time.RFC3339Nano),
	}

	run, ack := acceptMCPTransfer(params)
	if !run || !ack {
		t.Fatalf("acceptMCPTransfer = (%v, %v), want (true, true)", run, ack)
	}
	executeMCPTransfer(params)

	mu.Lock()
	defer mu.Unlock()
	if failCalled {
		t.Fatal("unexpected /fail call on valid upload")
	}
	if !completeCalled {
		t.Fatal("expected /complete to be called")
	}
	if completeSize != int64(len(payload)) || completeSHA != wantSHA {
		t.Fatalf("complete reported size=%d sha=%s, want size=%d sha=%s", completeSize, completeSHA, len(payload), wantSHA)
	}

	gotBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("written file bytes mismatch (got %d bytes, want %d bytes)", len(gotBytes), len(payload))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("overwritten mode = %o, want 0640", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected no leftover temp files, found %d entries", len(entries))
	}
}

func TestMCPTransferUploadZeroBytes(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000001"
		ticket     = "mca_upload_zero"
	)
	emptySHA := sha256Hex(nil)
	var getCalled, completeCalled atomic.Bool
	var gotSize int64
	var gotSHA string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertAgentTransferAuthHeaders(t, r, ticket)
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			getCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/complete":
			var body struct {
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotSize = body.Size
			gotSHA = body.SHA256
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	target := filepath.Join(t.TempDir(), "empty.bin")
	params := v2.MCPTransferParams{
		TaskID:         "op_zero_up",
		TransferID:     transferID,
		LeaseID:        "ls_zero_up",
		OperationID:    "op_zero_up",
		Direction:      "upload",
		Path:           target,
		Size:           0,
		ExpectedSHA256: emptySHA,
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if getCalled.Load() {
		t.Fatal("0-byte upload should not fetch chunks")
	}
	if !completeCalled.Load() || gotSize != 0 || gotSHA != emptySHA {
		t.Fatalf("complete=(%v, size=%d, sha=%s), want (true, 0, %s)", completeCalled.Load(), gotSize, gotSHA, emptySHA)
	}
	info, err := os.Stat(target)
	if err != nil || info.Size() != 0 {
		t.Fatalf("expected 0-byte target file, err=%v", err)
	}
}

func TestMCPTransferUploadSHA256MismatchCleansTempAndReportsFail(t *testing.T) {
	payload := []byte("actual bytes from server")
	const (
		transferID = "tr_000000000000000000000002"
		ticket     = "mca_upload_badsha"
	)
	var failReason string
	var completeCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/fail":
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			failReason = body.Error
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "badsha.bin")
	params := v2.MCPTransferParams{
		TaskID:         "op_badsha",
		TransferID:     transferID,
		LeaseID:        "ls_badsha",
		OperationID:    "op_badsha",
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		ExpectedSHA256: strings.Repeat("a", 64),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalled.Load() {
		t.Fatal("complete must not be called when sha256 mismatches")
	}
	if !strings.Contains(failReason, "sha256 mismatch") {
		t.Fatalf("fail reason = %q, want sha256 mismatch", failReason)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("target file must not exist after sha256 mismatch")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp file cleanup, found %d entries", len(entries))
	}
}

func TestMCPTransferDownloadMultiChunkRetryAndSHA256Rollback(t *testing.T) {
	payload := bytes.Repeat([]byte("Download-Chunk-Content-XYZ-9876543210"), 350) // ~12.95 KiB
	wantSHA := sha256Hex(payload)
	const (
		transferID = "tr_000000000000000000000003"
		ticket     = "mca_download_multi"
	)

	var (
		mu             sync.Mutex
		received       = make([]byte, len(payload))
		nextOffset     int64
		retried503Once bool
		completeSize   int64
		completeSHA    string
		completeCalled bool
		failCalled     bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertAgentTransferAuthHeaders(t, r, ticket)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/clients/transfers/"+transferID+"/chunks":
			cr := r.Header.Get("Content-Range")
			var start, end, total int64
			if _, err := fmt.Sscanf(cr, "bytes %d-%d/%d", &start, &end, &total); err != nil {
				http.Error(w, "bad Content-Range", http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if int64(len(body)) != end-start+1 || total != int64(len(payload)) {
				http.Error(w, "range mismatch", http.StatusBadRequest)
				return
			}
			mu.Lock()
			if start == 4096 && !retried503Once {
				retried503Once = true
				mu.Unlock()
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"transient gateway error"}`))
				return
			}
			if start != nextOffset {
				mu.Unlock()
				http.Error(w, "out of order", http.StatusConflict)
				return
			}
			copy(received[start:end+1], body)
			nextOffset = end + 1
			cur := nextOffset
			mu.Unlock()
			w.Header().Set("Upload-Offset", strconv.FormatInt(cur, 10))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"collecting"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/clients/transfers/"+transferID+"/complete":
			var body struct {
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			completeCalled = true
			completeSize = body.Size
			completeSHA = body.SHA256
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"ready"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/api/clients/transfers/"+transferID+"/fail":
			mu.Lock()
			failCalled = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	src := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	params := v2.MCPTransferParams{
		TaskID:      "op_dl_1",
		TransferID:  transferID,
		LeaseID:     "ls_dl_1",
		OperationID: "op_dl_1",
		Direction:   "download",
		Path:        src,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	mu.Lock()
	defer mu.Unlock()
	if failCalled {
		t.Fatal("unexpected /fail on valid download")
	}
	if !retried503Once {
		t.Fatal("expected 502 retry path to execute")
	}
	if !completeCalled || completeSize != int64(len(payload)) || completeSHA != wantSHA {
		t.Fatalf("complete=(%v, size=%d, sha=%s), want (true, %d, %s)", completeCalled, completeSize, completeSHA, len(payload), wantSHA)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("downloaded payload bytes mismatch")
	}
}

func TestMCPTransferDownloadZeroBytesSkipsChunks(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000004"
		ticket     = "mca_download_zero"
	)
	emptySHA := sha256Hex(nil)
	var chunkCalled, completeCalled atomic.Bool
	var gotSize int64
	var gotSHA string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			chunkCalled.Store(true)
			w.WriteHeader(http.StatusBadRequest)
		case "/api/clients/transfers/" + transferID + "/complete":
			var body struct {
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotSize = body.Size
			gotSHA = body.SHA256
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	src := filepath.Join(t.TempDir(), "empty.bin")
	if err := os.WriteFile(src, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	params := v2.MCPTransferParams{
		TaskID:      "op_dl_zero",
		TransferID:  transferID,
		LeaseID:     "ls_dl_zero",
		OperationID: "op_dl_zero",
		Direction:   "download",
		Path:        src,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if chunkCalled.Load() {
		t.Fatal("0-byte download must not POST /chunks")
	}
	if !completeCalled.Load() || gotSize != 0 || gotSHA != emptySHA {
		t.Fatalf("complete=(%v, size=%d, sha=%s), want (true, 0, %s)", completeCalled.Load(), gotSize, gotSHA, emptySHA)
	}
}

func TestMCPTransferDownload507ReportsFailWithoutRetry(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000005"
		ticket     = "mca_download_507"
	)
	var chunkCalls atomic.Int32
	var failReason atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			chunkCalls.Add(1)
			w.WriteHeader(http.StatusInsufficientStorage)
			_, _ = w.Write([]byte(`{"error":"temporary file transfer storage quota exceeded"}`))
		case "/api/clients/transfers/" + transferID + "/fail":
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			failReason.Store(body.Error)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	src := filepath.Join(t.TempDir(), "quota.bin")
	if err := os.WriteFile(src, []byte("some bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	params := v2.MCPTransferParams{
		TaskID:      "op_dl_507",
		TransferID:  transferID,
		LeaseID:     "ls_dl_507",
		OperationID: "op_dl_507",
		Direction:   "download",
		Path:        src,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if chunkCalls.Load() != 1 {
		t.Fatalf("507 must not retry, got %d chunk calls", chunkCalls.Load())
	}
	gotReason, _ := failReason.Load().(string)
	if !strings.Contains(gotReason, "storage quota exceeded") {
		t.Fatalf("fail reason = %q, want storage quota exceeded", gotReason)
	}
}

func TestMCPTransferDownloadDetectsTruncatedSourceFile(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000006"
		ticket     = "mca_download_trunc"
	)
	dir := t.TempDir()
	src := filepath.Join(dir, "shrinking.bin")
	if err := os.WriteFile(src, bytes.Repeat([]byte("A"), 8192), 0o644); err != nil {
		t.Fatal(err)
	}

	var failReason atomic.Value
	var completeCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			_, _ = io.Copy(io.Discard, r.Body)
			// Truncate the source file after chunk 1 so chunk 2 sees short read.
			_ = os.Truncate(src, 4096)
			w.Header().Set("Upload-Offset", "4096")
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/fail":
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			failReason.Store(body.Error)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	params := v2.MCPTransferParams{
		TaskID:      "op_dl_trunc",
		TransferID:  transferID,
		LeaseID:     "ls_dl_trunc",
		OperationID: "op_dl_trunc",
		Direction:   "download",
		Path:        src,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalled.Load() {
		t.Fatal("complete must not be called when source file was truncated")
	}
	gotReason, _ := failReason.Load().(string)
	if !strings.Contains(gotReason, "source file changed") {
		t.Fatalf("fail reason = %q, want source file changed", gotReason)
	}
}

func TestMCPTransferCancelDoesNotOverwriteTargetOrSendFail(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000007"
		ticket     = "mca_upload_cancel"
	)
	started := make(chan struct{})
	var failCalled atomic.Bool
	var completeCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			select {
			case <-started:
			default:
				close(started)
			}
			<-r.Context().Done()
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "cancel.bin")
	params := v2.MCPTransferParams{
		TaskID:      "op_cancel_tr",
		TransferID:  transferID,
		LeaseID:     "ls_cancel_tr",
		OperationID: "op_cancel_tr",
		Direction:   "upload",
		Path:        target,
		Size:        8192,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		executeMCPTransfer(params)
	}()

	<-started
	cancelMCPOperation("op_cancel_tr")
	t.Cleanup(func() {
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_cancel_tr")
		mcpRunMu.Unlock()
	})

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer did not terminate promptly after cancel")
	}

	if failCalled.Load() {
		t.Fatal("cancelled transfer must not call /fail")
	}
	if completeCalled.Load() {
		t.Fatal("cancelled transfer must not call /complete")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("cancelled upload must not create target file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp file cleanup on cancel, found %d entries", len(entries))
	}
}

func TestMCPTransferServer410StopsImmediatelyWithoutFail(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000008"
		ticket     = "mca_upload_410"
	)
	var getCalls atomic.Int32
	var failCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			getCalls.Add(1)
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":"transfer is no longer active"}`))
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	target := filepath.Join(t.TempDir(), "gone.bin")
	params := v2.MCPTransferParams{
		TaskID:      "op_gone",
		TransferID:  transferID,
		LeaseID:     "ls_gone",
		OperationID: "op_gone",
		Direction:   "upload",
		Path:        target,
		Size:        1024,
		ChunkBytes:  1024,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if getCalls.Load() != 1 {
		t.Fatalf("410 Gone must not retry, got %d calls", getCalls.Load())
	}
	if failCalled.Load() {
		t.Fatal("410 Gone must not trigger /fail")
	}
}

func TestMCPTransferRejectsRedirectWithoutLeakingCredentials(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000009"
		ticket     = "mca_redirect_secret"
	)
	var leaked atomic.Bool
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Lite-Transfer-Ticket") != "" {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	var failReason atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			http.Redirect(w, r, evilTarget.URL+"/steal", http.StatusFound)
		case "/api/clients/transfers/" + transferID + "/fail":
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			failReason.Store(body.Error)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	target := filepath.Join(t.TempDir(), "redir.bin")
	params := v2.MCPTransferParams{
		TaskID:      "op_redir",
		TransferID:  transferID,
		LeaseID:     "ls_redir",
		OperationID: "op_redir",
		Direction:   "upload",
		Path:        target,
		Size:        64,
		ChunkBytes:  64,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if leaked.Load() {
		t.Fatal("redirect leaked agent credentials to external target")
	}
	gotReason, _ := failReason.Load().(string)
	if !strings.Contains(gotReason, "redirect") {
		t.Fatalf("fail reason = %q, want redirect error", gotReason)
	}
}

func TestAcceptMCPTransferGuardsAndProcessV2EventDispatch(t *testing.T) {
	resetSeenEventsForTest(t)

	const (
		transferID = "tr_00000000000000000000000a"
		ticket     = "mca_dispatch_1"
	)
	done := make(chan struct{}, 1)
	var failReason atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/complete":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
			select {
			case done <- struct{}{}:
			default:
			}
		case "/api/clients/transfers/tr_00000000000000000000000b/fail":
			var body struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			failReason.Store(body.Error)
			w.WriteHeader(http.StatusOK)
			select {
			case done <- struct{}{}:
			default:
			}
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	// Invalid transfer_id (path traversal attempt) rejected without ack.
	if run, ack := acceptMCPTransfer(v2.MCPTransferParams{
		TransferID:  "../evil",
		AgentTicket: "mca_x",
		Direction:   "upload",
		Path:        "/tmp/x",
	}); run || ack {
		t.Fatalf("invalid transfer_id returned (%v, %v), want (false, false)", run, ack)
	}

	// Remote control disabled reports /fail and acks without running.
	pkg_flags.GlobalConfig.RemoteControlEnabled = false
	run, ack := acceptMCPTransfer(v2.MCPTransferParams{
		TaskID:      "op_rc_off",
		TransferID:  "tr_00000000000000000000000b",
		LeaseID:     "ls_rc_off",
		OperationID: "op_rc_off",
		Direction:   "upload",
		Path:        filepath.Join(t.TempDir(), "off.bin"),
		Size:        0,
		AgentTicket: ticket,
	})
	if run || !ack {
		t.Fatalf("remote disabled returned (%v, %v), want (false, true)", run, ack)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("expected /fail notification when remote control is disabled")
	}
	if got, _ := failReason.Load().(string); !strings.Contains(got, "remote control is disabled") {
		t.Fatalf("fail reason = %q, want remote control disabled", got)
	}
	pkg_flags.GlobalConfig.RemoteControlEnabled = true

	// processV2Event dispatches agent.mcp.transfer and deduplicates repeated transfer_id.
	target := filepath.Join(t.TempDir(), "via-event.bin")
	eventParams := map[string]any{
		"task_id":      "op_via_evt",
		"transfer_id":  transferID,
		"lease_id":     "ls_via_evt",
		"operation_id": "op_via_evt",
		"direction":    "upload",
		"path":         target,
		"size":         0,
		"chunk_bytes":  4096,
		"agent_ticket": ticket,
		"expires_at":   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if !processV2Event(nil, v2.MethodAgentMCPTransfer, eventParams, "evt-transfer-1") {
		t.Fatal("processV2Event rejected valid agent.mcp.transfer")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer dispatched via processV2Event did not complete")
	}
	// Duplicate transfer_id under a different eventID must not re-run.
	if run, ack := acceptMCPTransfer(v2.MCPTransferParams{
		TaskID:      "op_via_evt",
		TransferID:  transferID,
		LeaseID:     "ls_via_evt",
		OperationID: "op_via_evt",
		Direction:   "upload",
		Path:        target,
		Size:        0,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}); run || !ack {
		t.Fatalf("duplicate transfer_id returned (%v, %v), want (false, true)", run, ack)
	}
}

func TestMCPTransferActiveRunOutlivesOperationActivationDeadline(t *testing.T) {
	const (
		transferID = "tr_00000000000000000000000c"
		ticket     = "mca_long_run"
	)
	payload := []byte("hello-long-transfer")
	var completeCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			// Take longer than OperationDeadline (120ms), but well inside ExpiresAt (30s).
			time.Sleep(220 * time.Millisecond)
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	now := time.Now().UTC()
	target := filepath.Join(t.TempDir(), "long.bin")
	params := v2.MCPTransferParams{
		TaskID:                 "op_long",
		TransferID:             transferID,
		LeaseID:                "ls_long",
		OperationID:            "op_long",
		Direction:              "upload",
		Path:                   target,
		Size:                   int64(len(payload)),
		ChunkBytes:             4096,
		AgentTicket:            ticket,
		ExpiresAt:              now.Add(30 * time.Second).Format(time.RFC3339Nano),
		OperationDeadline:      now.Add(120 * time.Millisecond).Format(time.RFC3339Nano),
		ExecutionLeaseDeadline: now.Add(15 * time.Second).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if !completeCalled.Load() {
		t.Fatal("active transfer should be bounded by ExpiresAt rather than initial activation OperationDeadline")
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("file content mismatch: err=%v got=%q", err, string(got))
	}
}

func TestMCPTransferUploadCancelBeforeRenameLeavesTargetUntouched(t *testing.T) {
	const (
		transferID = "tr_00000000000000000000000d"
		ticket     = "mca_cancel_before_rename"
	)
	payload := []byte("new-payload-should-never-land")
	var completeCalled, failCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	oldHook := beforeUploadCommitHook
	beforeUploadCommitHook = func(id string) {
		if id == transferID {
			cancelMCPOperation("op_cancel_before_rename")
		}
	}
	t.Cleanup(func() {
		beforeUploadCommitHook = oldHook
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_cancel_before_rename")
		mcpRunMu.Unlock()
	})

	dir := t.TempDir()
	target := filepath.Join(dir, "existing.bin")
	if err := os.WriteFile(target, []byte("original-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	params := v2.MCPTransferParams{
		TaskID:         "op_cancel_before_rename",
		TransferID:     transferID,
		LeaseID:        "ls_cancel_before_rename",
		OperationID:    "op_cancel_before_rename",
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: sha256Hex(payload),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalled.Load() {
		t.Fatal("complete must not be called when cancelled before rename")
	}
	if failCalled.Load() {
		t.Fatal("fail must not be called when cancelled before rename")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "original-data" {
		t.Fatalf("target content = %q err=%v, want original-data", string(got), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected no temp/backup files left behind, found %d entries", len(entries))
	}
}

func TestMCPTransferUploadCancelAfterStageRollsBackTarget(t *testing.T) {
	const (
		transferID = "tr_00000000000000000000000e"
		ticket     = "mca_cancel_after_stage"
	)
	payload := []byte("staged-then-cancelled")
	var completeCalled, failCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	oldHook := afterUploadStageHook
	afterUploadStageHook = func(id string) {
		if id == transferID {
			cancelMCPOperation("op_cancel_after_stage")
		}
	}
	t.Cleanup(func() {
		afterUploadStageHook = oldHook
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_cancel_after_stage")
		mcpRunMu.Unlock()
	})

	dir := t.TempDir()
	target := filepath.Join(dir, "existing.bin")
	if err := os.WriteFile(target, []byte("original-before-stage"), 0o644); err != nil {
		t.Fatal(err)
	}

	params := v2.MCPTransferParams{
		TaskID:         "op_cancel_after_stage",
		TransferID:     transferID,
		LeaseID:        "ls_cancel_after_stage",
		OperationID:    "op_cancel_after_stage",
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: sha256Hex(payload),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalled.Load() {
		t.Fatal("complete must not be called when cancelled immediately after staging")
	}
	if failCalled.Load() {
		t.Fatal("fail must not be called on cancelled transfer")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "original-before-stage" {
		t.Fatalf("target content after rollback = %q err=%v, want original-before-stage", string(got), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected no backup/temp leftovers, found %d entries", len(entries))
	}
}

func TestMCPTransferUploadComplete503UncertainPreservesBackupWithoutFail(t *testing.T) {
	payload := []byte("uncertain-on-persistent-503")
	const (
		transferID = "tr_00000000000000000000000f"
		ticket     = "mca_503_uncertain"
	)
	var completeAttempts atomic.Int32
	var failCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeAttempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"upstream 503"}`))
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("original-backup-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	params := v2.MCPTransferParams{
		TaskID:         "op_" + transferID,
		TransferID:     transferID,
		LeaseID:        "ls_" + transferID,
		OperationID:    "op_" + transferID,
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: sha256Hex(payload),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	wantAttempts := int32(mcpTransferMaxChunkRetries + 1 + mcpTransferMaxConfirmRetries)
	if completeAttempts.Load() != wantAttempts {
		t.Fatalf("complete attempts = %d, want %d (retries + independent confirms)", completeAttempts.Load(), wantAttempts)
	}
	if failCalled.Load() {
		t.Fatal("must not report /fail when /complete outcome remains indeterminate")
	}
	// Both staged target and original backup must be preserved for safe recovery.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected target + preserved backup file, found %d entries", len(entries))
	}
	foundBackup := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".lite-mcp-backup-") {
			foundBackup = true
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil || string(data) != "original-backup-content" {
				t.Fatalf("preserved backup mismatch: err=%v data=%q", err, string(data))
			}
		}
	}
	if !foundBackup {
		t.Fatal("expected preserved .lite-mcp-backup-* file in uncertain state")
	}
}

func TestMCPTransferUploadCompleteAuthoritativeRejectionRollsBack(t *testing.T) {
	payload := []byte("should-rollback-on-rejection")
	for _, tc := range []struct {
		name       string
		transferID string
		overwrite  bool
		initial    string
		status     int
		respBody   string
		wantFail   bool
	}{
		{
			name:       "410-cancelled-overwrite",
			transferID: "tr_000000000000000000000010",
			overwrite:  true,
			initial:    "keep-me-intact",
			status:     http.StatusGone,
			respBody:   `{"error":"transfer is no longer active","state":"cancelled"}`,
			wantFail:   false,
		},
		{
			name:       "410-cancelled-new-file",
			transferID: "tr_000000000000000000000012",
			overwrite:  false,
			initial:    "",
			status:     http.StatusGone,
			respBody:   `{"error":"transfer is no longer active","state":"cancelled"}`,
			wantFail:   false,
		},
		{
			name:       "200-unexpected-cancelled-state",
			transferID: "tr_000000000000000000000013",
			overwrite:  true,
			initial:    "keep-on-200-cancelled",
			status:     http.StatusOK,
			respBody:   `{"state":"cancelled"}`,
			wantFail:   false,
		},
		{
			name:       "409-rejected-reports-fail-after-rollback",
			transferID: "tr_000000000000000000000014",
			overwrite:  true,
			initial:    "keep-on-409",
			status:     http.StatusConflict,
			respBody:   `{"error":"agent reported sha256 mismatch"}`,
			wantFail:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ticket := "mca_rej_" + tc.name
			var failCalled atomic.Bool

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/clients/transfers/" + tc.transferID + "/chunks":
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(payload)
				case "/api/clients/transfers/" + tc.transferID + "/complete":
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.respBody))
				case "/api/clients/transfers/" + tc.transferID + "/fail":
					failCalled.Store(true)
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer srv.Close()
			setupMCPTransferTestEnv(t, srv)

			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			if tc.initial != "" {
				if err := os.WriteFile(target, []byte(tc.initial), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			params := v2.MCPTransferParams{
				TaskID:         "op_" + tc.transferID,
				TransferID:     tc.transferID,
				LeaseID:        "ls_" + tc.transferID,
				OperationID:    "op_" + tc.transferID,
				Direction:      "upload",
				Path:           target,
				Size:           int64(len(payload)),
				Overwrite:      tc.overwrite,
				ExpectedSHA256: sha256Hex(payload),
				ChunkBytes:     4096,
				AgentTicket:    ticket,
				ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
			}
			if run, ack := acceptMCPTransfer(params); !run || !ack {
				t.Fatalf("accept = (%v,%v)", run, ack)
			}
			executeMCPTransfer(params)

			if failCalled.Load() != tc.wantFail {
				t.Fatalf("failCalled = %v, want %v", failCalled.Load(), tc.wantFail)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.initial != "" {
				got, err := os.ReadFile(target)
				if err != nil || string(got) != tc.initial {
					t.Fatalf("target after rollback = %q err=%v, want %q", string(got), err, tc.initial)
				}
				if len(entries) != 1 {
					t.Fatalf("expected only target file after rollback, found %d entries", len(entries))
				}
			} else {
				if _, err := os.Stat(target); !os.IsNotExist(err) {
					t.Fatal("newly created target file must be removed after rollback")
				}
				if len(entries) != 0 {
					t.Fatalf("expected empty directory after rollback, found %d entries", len(entries))
				}
			}
		})
	}
}

func TestMCPTransferUploadCompleteCancelInFlightConfirmsCompleted(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000015"
		ticket     = "mca_cancel_inflight_complete"
	)
	payload := []byte("committed-despite-inflight-cancel")
	var completeCalls atomic.Int32
	var failCalled atomic.Bool
	releaseFirst := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			_, _ = io.Copy(io.Discard, r.Body)
			call := completeCalls.Add(1)
			if call == 1 {
				// Simulate server committing the upload while agent's ctx is cancelled
				// before the response returns.
				cancelMCPOperation("op_" + transferID)
				select {
				case <-r.Context().Done():
				case <-releaseFirst:
				}
				return
			}
			// Independent short-lived idempotent confirmation receives 200 completed.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer func() {
		close(releaseFirst)
		srv.Close()
	}()
	setupMCPTransferTestEnv(t, srv)
	t.Cleanup(func() {
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_"+transferID)
		mcpRunMu.Unlock()
	})

	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("old-before-commit"), 0o644); err != nil {
		t.Fatal(err)
	}

	params := v2.MCPTransferParams{
		TaskID:         "op_" + transferID,
		TransferID:     transferID,
		LeaseID:        "ls_" + transferID,
		OperationID:    "op_" + transferID,
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: sha256Hex(payload),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalls.Load() != 2 {
		t.Fatalf("expected initial + independent confirm call, got %d", completeCalls.Load())
	}
	if failCalled.Load() {
		t.Fatal("must not call /fail when independent confirmation succeeded")
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("target = %q err=%v, want committed payload", string(got), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected backup removed after confirmed commit, found %d entries", len(entries))
	}
}

func TestMCPTransferUploadStageRestoreFailureDoesNotReportFail(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000016"
		ticket     = "mca_stage_restore_fail"
	)
	payload := []byte("new-payload-stage-fails")
	var completeCalled, failCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/clients/transfers/" + transferID + "/chunks":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/api/clients/transfers/" + transferID + "/complete":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case "/api/clients/transfers/" + transferID + "/fail":
			failCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("precious-original"), 0o644); err != nil {
		t.Fatal(err)
	}

	calls := 0
	restore := terminal.SetStageUploadRenameHookForTest(func(oldpath, newpath string) error {
		calls++
		if calls == 1 {
			return os.Rename(oldpath, newpath)
		}
		return os.ErrPermission
	})
	defer restore()

	params := v2.MCPTransferParams{
		TaskID:         "op_" + transferID,
		TransferID:     transferID,
		LeaseID:        "ls_" + transferID,
		OperationID:    "op_" + transferID,
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: sha256Hex(payload),
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	if completeCalled.Load() {
		t.Fatal("complete must not be called when staging failed")
	}
	if failCalled.Load() {
		t.Fatal("must not call /fail when staging restore failed and original remains in backup")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	foundBackup := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".lite-mcp-backup-") {
			foundBackup = true
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil || string(data) != "precious-original" {
				t.Fatalf("backup content mismatch: err=%v data=%q", err, string(data))
			}
		}
	}
	if !foundBackup {
		t.Fatal("expected preserved backup file after staging restore failure")
	}
}

func TestMCPTransferUploadCompleteAmbiguous200PreservesBackupWithoutFail(t *testing.T) {
	payload := []byte("ambiguous-200-payload")
	for idx, tc := range []struct {
		name     string
		respBody string
	}{
		{name: "empty-body", respBody: ""},
		{name: "empty-json-object", respBody: "{}"},
		{name: "json-null", respBody: "null"},
		{name: "non-terminal-collecting", respBody: `{"state":"collecting"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transferID := fmt.Sprintf("tr_00000000000000000000003%d", idx)
			ticket := "mca_ambig_" + tc.name
			var completeCalls atomic.Int32
			var failCalled atomic.Bool

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/clients/transfers/" + transferID + "/chunks":
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(payload)
				case "/api/clients/transfers/" + transferID + "/complete":
					completeCalls.Add(1)
					w.WriteHeader(http.StatusOK)
					if tc.respBody != "" {
						_, _ = w.Write([]byte(tc.respBody))
					}
				case "/api/clients/transfers/" + transferID + "/fail":
					failCalled.Store(true)
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer srv.Close()
			setupMCPTransferTestEnv(t, srv)

			dir := t.TempDir()
			target := filepath.Join(dir, "target.bin")
			if err := os.WriteFile(target, []byte("original-intact"), 0o644); err != nil {
				t.Fatal(err)
			}

			params := v2.MCPTransferParams{
				TaskID:         "op_" + transferID,
				TransferID:     transferID,
				LeaseID:        "ls_" + transferID,
				OperationID:    "op_" + transferID,
				Direction:      "upload",
				Path:           target,
				Size:           int64(len(payload)),
				Overwrite:      true,
				ExpectedSHA256: sha256Hex(payload),
				ChunkBytes:     4096,
				AgentTicket:    ticket,
				ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
			}
			if run, ack := acceptMCPTransfer(params); !run || !ack {
				t.Fatalf("accept = (%v,%v)", run, ack)
			}
			executeMCPTransfer(params)

			wantCalls := int32(mcpTransferMaxChunkRetries + 1 + mcpTransferMaxConfirmRetries)
			if completeCalls.Load() != wantCalls {
				t.Fatalf("%s: complete calls = %d, want %d", tc.name, completeCalls.Load(), wantCalls)
			}
			if failCalled.Load() {
				t.Fatalf("%s: must not call /fail on ambiguous 200 response", tc.name)
			}
			// Backup must remain preserved (neither committed nor blindly rolled back).
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				t.Fatalf("%s: expected target + preserved backup, found %d entries", tc.name, len(entries))
			}
			foundBackup := false
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".lite-mcp-backup-") {
					foundBackup = true
					data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
					if err != nil || string(data) != "original-intact" {
						t.Fatalf("%s: backup mismatch err=%v data=%q", tc.name, err, string(data))
					}
				}
			}
			if !foundBackup {
				t.Fatalf("%s: expected preserved backup file", tc.name)
			}
		})
	}
}

type asyncEarly503RoundTripper struct {
	mu           sync.Mutex
	chunkCalls   int
	received     []byte
	completeSHA  string
	completeSize int64
	completeOK   bool
	bgDone       chan struct{}
}

func (rt *asyncEarly503RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case strings.HasSuffix(req.URL.Path, "/chunks"):
		rt.mu.Lock()
		rt.chunkCalls++
		call := rt.chunkCalls
		rt.mu.Unlock()
		if call == 1 {
			// Return 503 immediately while a background goroutine keeps reading
			// req.Body concurrently to expose any data race with retry/hash state.
			body := req.Body
			go func() {
				defer close(rt.bgDone)
				buf := make([]byte, 256)
				for {
					_, err := body.Read(buf)
					if err != nil {
						_ = body.Close()
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"error":"early proxy 503"}`)),
				Request:    req,
			}, nil
		}
		data, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		rt.mu.Lock()
		rt.received = append(rt.received, data...)
		off := len(rt.received)
		rt.mu.Unlock()
		hdr := make(http.Header)
		hdr.Set("Upload-Offset", strconv.Itoa(off))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader(`{"state":"collecting"}`)),
			Request:    req,
		}, nil

	case strings.HasSuffix(req.URL.Path, "/complete"):
		var body struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}
		_ = json.NewDecoder(req.Body).Decode(&body)
		_ = req.Body.Close()
		rt.mu.Lock()
		rt.completeOK = true
		rt.completeSize = body.Size
		rt.completeSHA = body.SHA256
		rt.mu.Unlock()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"state":"ready"}`)),
			Request:    req,
		}, nil

	default:
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{}`)),
			Request:    req,
		}, nil
	}
}

func TestMCPTransferDownloadEarly503AsyncBodyReadNoRace(t *testing.T) {
	const (
		transferID = "tr_000000000000000000000011"
		ticket     = "mca_async_503"
	)
	payload := bytes.Repeat([]byte("Async-Early-503-Race-Check-0123456789"), 250) // ~9.25 KiB
	wantSHA := sha256Hex(payload)

	rt := &asyncEarly503RoundTripper{bgDone: make(chan struct{})}
	dummySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer dummySrv.Close()
	setupMCPTransferTestEnv(t, dummySrv)
	mcpTransferHTTPClientFn = func(timeout time.Duration) *http.Client {
		return &http.Client{Transport: rt, Timeout: timeout}
	}

	src := filepath.Join(t.TempDir(), "async.bin")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	params := v2.MCPTransferParams{
		TaskID:      "op_async_503",
		TransferID:  transferID,
		LeaseID:     "ls_async_503",
		OperationID: "op_async_503",
		Direction:   "download",
		Path:        src,
		ChunkBytes:  4096,
		AgentTicket: ticket,
		ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(params); !run || !ack {
		t.Fatalf("accept = (%v,%v)", run, ack)
	}
	executeMCPTransfer(params)

	select {
	case <-rt.bgDone:
	case <-time.After(3 * time.Second):
		t.Fatal("background reader goroutine did not exit")
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !rt.completeOK {
		t.Fatal("expected download to succeed after early 503 retry")
	}
	if rt.completeSize != int64(len(payload)) || rt.completeSHA != wantSHA {
		t.Fatalf("complete=(size=%d, sha=%s), want (size=%d, sha=%s)", rt.completeSize, rt.completeSHA, len(payload), wantSHA)
	}
	if !bytes.Equal(rt.received, payload) {
		t.Fatal("retransmitted bytes do not match source payload")
	}
}

func TestMCPTransferDownloadDetectsOverwriteGrowthAndPathSwap(t *testing.T) {
	var renameDenied atomic.Bool
	for idx, tc := range []struct {
		name   string
		mutate func(t *testing.T, dir, src string)
	}{
		{
			name: "same-length-overwrite",
			mutate: func(t *testing.T, dir, src string) {
				f, err := os.OpenFile(src, os.O_WRONLY, 0)
				if err != nil {
					t.Errorf("open for overwrite: %v", err)
					return
				}
				_, _ = f.WriteAt(bytes.Repeat([]byte("B"), 4096), 4096)
				_ = f.Close()
				future := time.Now().Add(2 * time.Second)
				_ = os.Chtimes(src, future, future)
			},
		},
		{
			name: "file-growth",
			mutate: func(t *testing.T, dir, src string) {
				f, err := os.OpenFile(src, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					t.Errorf("open for append: %v", err)
					return
				}
				_, _ = f.Write([]byte("extra-appended-bytes"))
				_ = f.Close()
			},
		},
		{
			name: "path-replaced-by-rename",
			mutate: func(t *testing.T, dir, src string) {
				other := filepath.Join(dir, "swapped.bin")
				if err := os.WriteFile(other, bytes.Repeat([]byte("A"), 8192), 0o644); err != nil {
					t.Errorf("write replacement: %v", err)
					return
				}
				if err := os.Rename(other, src); err != nil {
					if runtime.GOOS == "windows" && os.IsPermission(err) {
						renameDenied.Store(true)
						return
					}
					t.Errorf("rename replacement: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transferID := fmt.Sprintf("tr_00000000000000000000002%d", idx)
			ticket := "mca_mut_" + tc.name
			dir := t.TempDir()
			src := filepath.Join(dir, "mutated.bin")
			if err := os.WriteFile(src, bytes.Repeat([]byte("A"), 8192), 0o644); err != nil {
				t.Fatal(err)
			}

			var chunkCount atomic.Int32
			var completeCalled atomic.Bool
			var failReason atomic.Value

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/clients/transfers/" + transferID + "/chunks":
					_, _ = io.Copy(io.Discard, r.Body)
					n := chunkCount.Add(1)
					if n == 1 {
						tc.mutate(t, dir, src)
					}
					w.Header().Set("Upload-Offset", strconv.Itoa(int(n)*4096))
					w.WriteHeader(http.StatusOK)
				case "/api/clients/transfers/" + transferID + "/complete":
					completeCalled.Store(true)
					_, _ = w.Write([]byte(`{"state":"ready"}`))
				case "/api/clients/transfers/" + transferID + "/fail":
					var body struct {
						Error string `json:"error"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					failReason.Store(body.Error)
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer srv.Close()
			setupMCPTransferTestEnv(t, srv)

			params := v2.MCPTransferParams{
				TaskID:      "op_" + transferID,
				TransferID:  transferID,
				LeaseID:     "ls_" + transferID,
				OperationID: "op_" + transferID,
				Direction:   "download",
				Path:        src,
				ChunkBytes:  4096,
				AgentTicket: ticket,
				ExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
			}
			if run, ack := acceptMCPTransfer(params); !run || !ack {
				t.Fatalf("accept = (%v,%v)", run, ack)
			}
			executeMCPTransfer(params)

			if renameDenied.Load() {
				if !completeCalled.Load() || failReason.Load() != nil {
					t.Fatal("unchanged file should complete when Windows denies replacement")
				}
				return
			}
			if completeCalled.Load() {
				t.Fatalf("%s: /complete must not be called after source file mutation", tc.name)
			}
			reason, _ := failReason.Load().(string)
			if !strings.Contains(reason, "source file changed") {
				t.Fatalf("%s: fail reason = %q, want source file changed", tc.name, reason)
			}
		})
	}
}

func TestMCPTransferUploadAmbiguousCompleteThenForbidden(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"MCP disabled"}`))
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)
	params := v2.MCPTransferParams{TransferID: "tr_0000000000000000000000ab", Direction: "upload", AgentTicket: "mca_confirm"}
	outcome, err := postMCPTransferComplete(t.Context(), params, 0, sha256Hex(nil))
	if attempts.Load() < 2 || outcome != completeOutcomeIndeterminate || err == nil {
		t.Fatalf("attempts=%d outcome=%v err=%v", attempts.Load(), outcome, err)
	}
}

func TestMCPTransferUploadReadOnlyTargetPreservesModeAndCleansTemp(t *testing.T) {
	payload := []byte("updated-readonly-payload")
	wantSHA := sha256Hex(payload)
	const (
		cancelTransferID = "tr_0000000000000000000000ac"
		okTransferID     = "tr_0000000000000000000000ad"
		ticket           = "mca_upload_readonly"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/chunks"):
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"completed"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fail"):
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	setupMCPTransferTestEnv(t, srv)

	dir := t.TempDir()
	target := filepath.Join(dir, "readonly.bin")
	if err := os.WriteFile(target, []byte("original"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o600) })

	// 1) Cancel right before commit after reading chunks into temp file: no temp file leak.
	oldHook := beforeUploadCommitHook
	beforeUploadCommitHook = func(id string) {
		if id == cancelTransferID {
			cancelMCPOperation("op_ro_cancel")
		}
	}
	t.Cleanup(func() {
		beforeUploadCommitHook = oldHook
		mcpRunMu.Lock()
		delete(mcpCancelled, "op_ro_cancel")
		mcpRunMu.Unlock()
	})

	cancelParams := v2.MCPTransferParams{
		TaskID:         "op_ro_cancel",
		TransferID:     cancelTransferID,
		LeaseID:        "ls_ro_cancel",
		OperationID:    "op_ro_cancel",
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(cancelParams); !run || !ack {
		t.Fatalf("accept cancel = (%v,%v)", run, ack)
	}
	executeMCPTransfer(cancelParams)
	beforeUploadCommitHook = oldHook

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "readonly.bin" {
		t.Fatalf("expected no leaked temp files after cancelled read-only upload, got %v", entries)
	}

	// 2) Normal overwrite succeeds, preserves read-only mode, and leaves zero temp/backup files.
	okParams := v2.MCPTransferParams{
		TaskID:         "op_ro_ok",
		TransferID:     okTransferID,
		LeaseID:        "ls_ro_ok",
		OperationID:    "op_ro_ok",
		Direction:      "upload",
		Path:           target,
		Size:           int64(len(payload)),
		Overwrite:      true,
		ExpectedSHA256: wantSHA,
		ChunkBytes:     4096,
		AgentTicket:    ticket,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if run, ack := acceptMCPTransfer(okParams); !run || !ack {
		t.Fatalf("accept ok = (%v,%v)", run, ack)
	}
	executeMCPTransfer(okParams)

	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("overwritten read-only target = %q, err=%v", got, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm()&0o200 != 0 {
		t.Fatalf("expected read-only mode preserved on target, mode=%o err=%v", info.Mode().Perm(), err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "readonly.bin" {
		t.Fatalf("expected no leaked temp/backup files after read-only upload, got %v", entries)
	}
}
