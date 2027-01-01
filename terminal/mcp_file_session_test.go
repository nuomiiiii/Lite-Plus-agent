package terminal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestMCPFileSessionKeepsUploadAcrossCalls(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "out.bin")
	leaseID := "ls_session_upload"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	startRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.start",
		"id":        "start",
		"path":      target,
		"size":      4,
		"overwrite": true,
	})
	started, err := ExecuteMCPFileForLease(context.Background(), leaseID, startRaw)
	if err != nil {
		t.Fatal(err)
	}
	uploadID := fileResponseData(t, started)["upload_id"].(string)
	if uploadID == "" {
		t.Fatalf("missing upload_id: %#v", started)
	}

	chunkRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.chunk",
		"id":        "chunk",
		"upload_id": uploadID,
		"data":      base64.StdEncoding.EncodeToString([]byte("abcd")),
	})
	if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, chunkRaw); err != nil {
		t.Fatalf("chunk: %v", err)
	}

	finishRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.finish",
		"id":        "finish",
		"upload_id": uploadID,
	})
	if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, finishRaw); err != nil {
		t.Fatalf("finish: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abcd" {
		t.Fatalf("uploaded file = %q", got)
	}
}

func TestMCPFileSessionAcceptsConcurrentChunks(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "out.bin")
	leaseID := "ls_session_parallel"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	startRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.start",
		"id":        "start",
		"path":      target,
		"size":      6,
		"overwrite": true,
	})
	started, err := ExecuteMCPFileForLease(context.Background(), leaseID, startRaw)
	if err != nil {
		t.Fatal(err)
	}
	uploadID := fileResponseData(t, started)["upload_id"].(string)

	var group sync.WaitGroup
	errs := make(chan error, 2)
	send := func(id string, offset int, data string) {
		defer group.Done()
		raw, _ := json.Marshal(map[string]any{
			"type":      "file.upload.chunk",
			"id":        id,
			"upload_id": uploadID,
			"offset":    offset,
			"data":      base64.StdEncoding.EncodeToString([]byte(data)),
		})
		if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, raw); err != nil {
			errs <- err
		}
	}
	group.Add(2)
	go send("late", 3, "xyz")
	go send("early", 0, "abc")
	group.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	finishRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.finish",
		"id":        "finish",
		"upload_id": uploadID,
	})
	if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, finishRaw); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abcxyz" {
		t.Fatalf("uploaded file = %q", got)
	}
}

func TestMCPFileChunkWaitDoesNotBlockOtherOps(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "out.bin")
	leaseID := "ls_session_lock"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	startRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.start",
		"id":        "start",
		"path":      target,
		"size":      6,
		"overwrite": true,
	})
	started, err := ExecuteMCPFileForLease(context.Background(), leaseID, startRaw)
	if err != nil {
		t.Fatal(err)
	}
	uploadID := fileResponseData(t, started)["upload_id"].(string)

	lateCtx, lateCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer lateCancel()
	lateDone := make(chan error, 1)
	go func() {
		raw, _ := json.Marshal(map[string]any{
			"type":      "file.upload.chunk",
			"id":        "late",
			"upload_id": uploadID,
			"offset":    3,
			"data":      base64.StdEncoding.EncodeToString([]byte("xyz")),
		})
		_, err := ExecuteMCPFileForLease(lateCtx, leaseID, raw)
		lateDone <- err
	}()
	select {
	case err := <-lateDone:
		t.Fatalf("late chunk returned before its prefix: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	listCtx, listCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer listCancel()
	listRaw, _ := json.Marshal(map[string]any{
		"type": "file.list",
		"id":   "list",
		"path": directory,
	})
	if _, err := ExecuteMCPFileForLease(listCtx, leaseID, listRaw); err != nil {
		t.Fatalf("list blocked behind an out-of-order chunk: %v", err)
	}

	earlyRaw, _ := json.Marshal(map[string]any{
		"type":      "file.upload.chunk",
		"id":        "early",
		"upload_id": uploadID,
		"offset":    0,
		"data":      base64.StdEncoding.EncodeToString([]byte("abc")),
	})
	if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, earlyRaw); err != nil {
		t.Fatal(err)
	}
	if err := <-lateDone; err != nil {
		t.Fatal(err)
	}
}

func TestMCPFileDownloadHandleReadsChunks(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "src.bin")
	if err := os.WriteFile(target, []byte("hello-download"), 0o600); err != nil {
		t.Fatal(err)
	}
	leaseID := "ls_session_download"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	beginRaw, _ := json.Marshal(map[string]any{
		"type":        "file.download.begin",
		"id":          "begin",
		"path":        target,
		"download_id": "dl_test",
	})
	begun, err := ExecuteMCPFileForLease(context.Background(), leaseID, beginRaw)
	if err != nil {
		t.Fatal(err)
	}
	if fileResponseData(t, begun)["download_id"] != "dl_test" {
		t.Fatalf("begin = %#v", begun)
	}

	readRaw, _ := json.Marshal(map[string]any{
		"type":        "file.download.read",
		"id":          "read",
		"download_id": "dl_test",
		"offset":      0,
		"max_bytes":   5,
	})
	read, err := ExecuteMCPFileForLease(context.Background(), leaseID, readRaw)
	if err != nil {
		t.Fatal(err)
	}
	content, _ := base64.StdEncoding.DecodeString(fileResponseData(t, read)["content"].(string))
	if string(content) != "hello" {
		t.Fatalf("chunk = %q", content)
	}
}

func fileResponseData(t *testing.T, value any) map[string]any {
	t.Helper()
	message, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("response type = %T", value)
	}
	if okFlag, _ := message["ok"].(bool); !okFlag {
		t.Fatalf("file response failed: %#v", message)
	}
	data, _ := message["data"].(map[string]any)
	if data == nil {
		t.Fatalf("missing data: %#v", message)
	}
	return data
}

func TestMCPFileCancelledWhileWaitingDoesNotWrite(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "late-write.txt")
	leaseID := "ls_cancel_before_write"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	session := getMCPFileSession(leaseID)
	session.mu.Lock()

	payload, _ := json.Marshal(map[string]any{
		"type":     "file.write",
		"id":       "write",
		"path":     target,
		"content":  "should-not-land",
		"encoding": "utf-8",
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := ExecuteMCPFileForLease(ctx, leaseID, payload)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	session.mu.Unlock()
	if err := <-done; err == nil {
		t.Fatal("cancelled wait should return an error")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("cancelled write created %s", target)
	}
}

func TestMCPFileRejectsStreamingDownload(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "stream.bin")
	if err := os.WriteFile(target, []byte("streaming-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	leaseID := "ls_reject_stream_download"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	payload, _ := json.Marshal(map[string]any{
		"type": "file.download",
		"id":   "dl_stream",
		"path": target,
	})
	if _, err := ExecuteMCPFileForLease(context.Background(), leaseID, payload); err == nil {
		t.Fatal("expected ExecuteMCPFileForLease to reject streaming file.download")
	}
	session := getMCPFileSession(leaseID)
	session.manager.mu.Lock()
	active := session.manager.activeDownloads
	session.manager.mu.Unlock()
	if active != 0 {
		t.Fatalf("rejected file.download leaked activeDownloads=%d", active)
	}
}

func TestMCPFileCancelledContextDoesNotCreateSession(t *testing.T) {
	leaseID := "ls_cancelled_no_session"
	t.Cleanup(func() { CloseMCPFileSession(leaseID) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	payload, _ := json.Marshal(map[string]any{
		"type": "file.list",
		"id":   "list-cancelled",
		"path": t.TempDir(),
	})
	if _, err := ExecuteMCPFileForLease(ctx, leaseID, payload); err == nil {
		t.Fatal("expected cancelled context to return an error")
	}

	mcpFileMu.Lock()
	_, exists := mcpFileSessions[mcpFileLeaseKey(leaseID)]
	mcpFileMu.Unlock()
	if exists {
		t.Fatalf("cancelled ExecuteMCPFileForLease leaked session for %q", leaseID)
	}
}
