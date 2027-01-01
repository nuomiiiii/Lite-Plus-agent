package terminal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingFileWriter struct {
	mu       sync.Mutex
	messages []map[string]any
}

func (writer *recordingFileWriter) writeJSON(value any) error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	message, ok := value.(map[string]any)
	if ok {
		writer.messages = append(writer.messages, message)
	}
	return nil
}

func (writer *recordingFileWriter) last(t *testing.T) map[string]any {
	t.Helper()
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if len(writer.messages) == 0 {
		t.Fatal("expected a file manager response")
	}
	return writer.messages[len(writer.messages)-1]
}

func responseOK(t *testing.T, response map[string]any) bool {
	t.Helper()
	ok, exists := response["ok"].(bool)
	if !exists {
		t.Fatalf("response has no boolean ok field: %#v", response)
	}
	return ok
}

func offsetPtr(value int) *int {
	return &value
}

func TestBrowserUploadChunksWithoutOffsetAppendSequentially(t *testing.T) {
	target := filepath.Join(t.TempDir(), "browser-upload.bin")
	first := make([]byte, 256*1024)
	for i := range first {
		first[i] = 'a'
	}
	second := []byte("x")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: int64(len(first) + len(second))})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	for index, data := range [][]byte{first, second} {
		payload, err := json.Marshal(map[string]any{
			"type":      "file.upload.chunk",
			"id":        "chunk",
			"upload_id": uploadID,
			"data":      base64.StdEncoding.EncodeToString(data),
		})
		if err != nil {
			t.Fatal(err)
		}
		manager.handle(payload)
		if !responseOK(t, writer.last(t)) {
			t.Fatalf("legacy browser chunk %d failed: %#v", index, writer.last(t))
		}
	}
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("legacy browser finish failed: %#v", writer.last(t))
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(actual) != len(first)+len(second) || actual[len(actual)-1] != 'x' {
		t.Fatalf("legacy browser upload content length=%d last=%q", len(actual), actual[len(actual)-1:])
	}
}

func TestUploadExplicitZeroOffsetAfterProgressIsRejected(t *testing.T) {
	target := filepath.Join(t.TempDir(), "rewind.bin")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: 6})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c0", UploadID: uploadID, Offset: offsetPtr(0), Data: base64.StdEncoding.EncodeToString([]byte("abc"))})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("first chunk failed: %#v", writer.last(t))
	}
	payload, err := json.Marshal(map[string]any{
		"type":      "file.upload.chunk",
		"id":        "c1",
		"upload_id": uploadID,
		"offset":    0,
		"data":      base64.StdEncoding.EncodeToString([]byte("xyz")),
	})
	if err != nil {
		t.Fatal(err)
	}
	manager.handle(payload)
	response := writer.last(t)
	if responseOK(t, response) || response["error"] != "upload chunk offset mismatch" {
		t.Fatalf("explicit offset 0 after progress should fail: %#v", response)
	}
}

func uploadIDFromResponse(t *testing.T, response map[string]any) string {
	t.Helper()
	data, ok := response["data"].(map[string]any)
	if !ok {
		t.Fatalf("response has no data: %#v", response)
	}
	id, ok := data["upload_id"].(string)
	if !ok || id == "" {
		t.Fatalf("response has no upload id: %#v", response)
	}
	return id
}

func TestSQLiteFilesUseNormalFileOperations(t *testing.T) {
	directory := t.TempDir()
	database := filepath.Join(directory, "lite.db")
	payload := append([]byte("SQLite format 3\x00"), make([]byte, 32)...)
	if err := os.WriteFile(database, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	destination := filepath.Join(directory, "renamed.db")
	manager.rename(fileRequest{Type: "file.rename", ID: "rename", Path: database, Destination: destination})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("SQLite file rename failed: %#v", writer.last(t))
	}
	if content, err := os.ReadFile(destination); err != nil || string(content) != string(payload) {
		t.Fatalf("renamed SQLite file changed: content=%q err=%v", content, err)
	}
}

func TestFilesystemRootCannotBeRenamed(t *testing.T) {
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.rename(fileRequest{
		Type:        "file.rename",
		ID:          "rename-root",
		Path:        filesystemRoots()[0],
		Destination: filepath.Join(t.TempDir(), "renamed-root"),
	})
	if responseOK(t, writer.last(t)) {
		t.Fatal("filesystem root was renamed")
	}
}

func TestCopyRegularFile(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(directory, "source.txt")
	destination := filepath.Join(directory, "destination.txt")
	if err := os.WriteFile(source, []byte("copied content"), 0o640); err != nil {
		t.Fatal(err)
	}
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.handle([]byte(`{"type":"file.copy","id":"copy","path":"` + filepath.ToSlash(source) + `","destination":"` + filepath.ToSlash(destination) + `"}`))
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("regular file copy failed: %#v", writer.last(t))
	}
	content, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "copied content" {
		t.Fatalf("copied content = %q", content)
	}
}

func TestCopyDirectoryRecursively(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source")
	destination := filepath.Join(parent, "destination")
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "nested", "notes.txt"), []byte("nested"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := copyPathCtx(context.Background(), source, destination); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(destination, "nested", "notes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "nested" {
		t.Fatalf("copied nested content = %q", content)
	}
}

func TestCopyRejectsUnsafeSources(t *testing.T) {
	parent := t.TempDir()
	regularDirectory := filepath.Join(parent, "regular-directory")
	if err := os.Mkdir(regularDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyPathCtx(context.Background(), regularDirectory, filepath.Join(regularDirectory, "nested-copy")); err == nil {
		t.Fatal("directory was copied into itself")
	}

	regular := filepath.Join(parent, "regular.txt")
	if err := os.WriteFile(regular, []byte("regular"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(parent, "link.txt")
	if err := os.Symlink(regular, symlink); err == nil {
		if err := copyPathCtx(context.Background(), symlink, filepath.Join(parent, "link-copy")); err == nil {
			t.Fatal("symbolic link was copied")
		}
	}
}

func TestCopyRejectsExistingDestination(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(parent, "source.txt")
	destination := filepath.Join(parent, "destination.txt")
	if err := os.WriteFile(source, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyPathCtx(context.Background(), source, destination); err == nil {
		t.Fatal("copy replaced an existing destination")
	}
	content, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "existing" {
		t.Fatalf("existing destination changed to %q", content)
	}
}

func TestUploadAllowsSQLiteContent(t *testing.T) {
	target := filepath.Join(t.TempDir(), "innocent.txt")
	payload := append([]byte("SQLite format 3\x00"), make([]byte, 64)...)
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: int64(len(payload))})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "chunk", UploadID: uploadID, Data: base64.StdEncoding.EncodeToString(payload)})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("upload chunk failed: %#v", writer.last(t))
	}
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("SQLite content upload failed: %#v", writer.last(t))
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != string(payload) {
		t.Fatalf("uploaded SQLite content changed: content=%q err=%v", content, err)
	}
}

func TestRegularUploadCompletes(t *testing.T) {
	target := filepath.Join(t.TempDir(), "notes.txt")
	payload := []byte("regular remote file\n")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: int64(len(payload))})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "chunk", UploadID: uploadID, Data: base64.StdEncoding.EncodeToString(payload)})
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("regular upload failed: %#v", writer.last(t))
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != string(payload) {
		t.Fatalf("uploaded content = %q, want %q", actual, payload)
	}
}

func TestUploadIdenticalChunksAtDifferentOffsets(t *testing.T) {
	target := filepath.Join(t.TempDir(), "repeat.bin")
	chunk := []byte("abc")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: int64(len(chunk) * 2)})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c0", UploadID: uploadID, Offset: offsetPtr(0), Data: base64.StdEncoding.EncodeToString(chunk)})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("first chunk failed: %#v", writer.last(t))
	}
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c1", UploadID: uploadID, Offset: offsetPtr(3), Data: base64.StdEncoding.EncodeToString(chunk)})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("second identical chunk failed: %#v", writer.last(t))
	}
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("finish failed: %#v", writer.last(t))
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != "abcabc" {
		t.Fatalf("uploaded content = %q, want abcabc", actual)
	}
}

func TestUploadChunkAcceptsOutOfOrderChunks(t *testing.T) {
	target := filepath.Join(t.TempDir(), "skip.bin")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: 6})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c1", UploadID: uploadID, Offset: offsetPtr(3), Data: base64.StdEncoding.EncodeToString([]byte("xyz"))})
	if len(writer.messages) != 1 {
		t.Fatalf("future chunk should wait for the missing prefix, messages %#v", writer.messages)
	}
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c0", UploadID: uploadID, Offset: offsetPtr(0), Data: base64.StdEncoding.EncodeToString([]byte("abc"))})
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("out-of-order upload failed: %#v", writer.last(t))
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != "abcxyz" {
		t.Fatalf("uploaded content = %q, want abcxyz", actual)
	}
}

func TestBinaryDownloadStreamsRawChunks(t *testing.T) {
	target := filepath.Join(t.TempDir(), "blob.bin")
	payload := []byte("hello-binary")
	if err := os.WriteFile(target, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &recordingBinaryWriter{}
	manager := newFileManager(writer)
	defer manager.close()
	manager.download(fileRequest{Type: "file.download", ID: "download", Path: target, Binary: true})
	if len(writer.binary) != 1 {
		t.Fatalf("binary frames = %d, want 1", len(writer.binary))
	}
	frame, ok := parseDownloadFrame(writer.binary[0])
	if !ok || frame.requestID != "download" || frame.sequence != 0 || string(frame.payload) != string(payload) {
		t.Fatalf("download frame = %#v, ok %v", frame, ok)
	}
}

type recordingBinaryWriter struct {
	recordingFileWriter
	binary [][]byte
}

func (writer *recordingBinaryWriter) writeBinary(data []byte) error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	writer.binary = append(writer.binary, append([]byte(nil), data...))
	return nil
}

func TestOverwriteUploadReplacesRegularFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := []byte("replacement")
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "start", Path: target, Size: int64(len(payload)), Overwrite: true})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "chunk", UploadID: uploadID, Data: base64.StdEncoding.EncodeToString(payload)})
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "finish", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("overwrite upload failed: %#v", writer.last(t))
	}
	actual, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != string(payload) {
		t.Fatalf("overwritten content = %q, want %q", actual, payload)
	}
	backups, err := filepath.Glob(filepath.Join(filepath.Dir(target), ".lite-backup-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("overwrite left backup files: %v", backups)
	}
}

func TestDownloadErrorUsesDownloadErrorFrame(t *testing.T) {
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()
	manager.download(fileRequest{Type: "file.download", ID: "download", Path: filepath.Join(t.TempDir(), "missing.txt")})
	response := writer.last(t)
	if response["type"] != "file.download.error" || response["id"] != "download" {
		t.Fatalf("unexpected download error response: %#v", response)
	}
}

func TestFileManagerBusyWhenQueueFull(t *testing.T) {
	origWorkers, origQueue := fileWorkerCount, fileQueueSize
	fileWorkerCount, fileQueueSize = 1, 1
	t.Cleanup(func() {
		fileWorkerCount, fileQueueSize = origWorkers, origQueue
	})

	writer := &recordingFileWriter{}
	block := make(chan struct{})
	entered := make(chan struct{}, 2)
	manager := newFileManager(writer)
	manager.beforeHandle = func() {
		entered <- struct{}{}
		<-block
	}
	defer func() {
		close(block)
		manager.close()
	}()

	dir := filepath.ToSlash(t.TempDir())
	payload := func(id string) []byte {
		return []byte(`{"type":"file.list","id":"` + id + `","path":"` + dir + `"}`)
	}
	manager.enqueue(payload("one"))
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not pick up the first job")
	}
	manager.enqueue(payload("queued"))
	manager.enqueue(payload("busy"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		writer.mu.Lock()
		for _, message := range writer.messages {
			if message["id"] == "busy" {
				writer.mu.Unlock()
				if responseOK(t, message) {
					t.Fatalf("busy enqueue succeeded: %#v", message)
				}
				errText, _ := message["error"].(string)
				if !strings.Contains(errText, "busy") {
					t.Fatalf("expected busy error, got %#v", message)
				}
				return
			}
		}
		writer.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("did not receive busy response")
}

func TestConcurrentUploadsAreCapped(t *testing.T) {
	directory := t.TempDir()
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "a", Path: filepath.Join(directory, "a.bin"), Size: 10})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("first upload was rejected: %#v", writer.last(t))
	}
	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "b", Path: filepath.Join(directory, "b.bin"), Size: 10})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("second upload was rejected: %#v", writer.last(t))
	}
	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "c", Path: filepath.Join(directory, "c.bin"), Size: 10})
	if responseOK(t, writer.last(t)) {
		t.Fatal("third concurrent upload was accepted")
	}
}

func TestSessionUploadReservationRespectsTransferLimit(t *testing.T) {
	directory := t.TempDir()
	writer := &recordingFileWriter{}
	manager := newFileManager(writer)
	defer manager.close()

	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "big", Path: filepath.Join(directory, "big.bin"), Size: maxFileTransferSize})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("full-size upload was rejected: %#v", writer.last(t))
	}
	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "overflow", Path: filepath.Join(directory, "overflow.bin"), Size: 1})
	if responseOK(t, writer.last(t)) {
		t.Fatal("session upload reservation overflow was accepted")
	}
}

func TestOverwriteReadOnlyFileLeavesNoTempLeak(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "readonly.txt")
	if err := os.WriteFile(target, []byte("v1"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o600) })

	writer := &recordingFileWriter{}
	manager := newSyncFileManager(writer)
	defer manager.close()

	manager.write(context.Background(), fileRequest{
		Type:      "file.write",
		ID:        "w1",
		Path:      target,
		Content:   "v2",
		Encoding:  "utf-8",
		Overwrite: true,
	})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("write overwrite read-only failed: %#v", writer.last(t))
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "v2" {
		t.Fatalf("after write target = %q, err=%v", got, err)
	}
	if runtime.GOOS == "windows" {
		if info, err := os.Stat(target); err != nil || info.Mode().Perm()&0o200 != 0 {
			t.Fatalf("expected read-only mode preserved after write, mode=%o err=%v", info.Mode().Perm(), err)
		}
	}

	payload := []byte("v3-upload")
	manager.startUpload(fileRequest{Type: "file.upload.start", ID: "s1", Path: target, Size: int64(len(payload)), Overwrite: true})
	uploadID := uploadIDFromResponse(t, writer.last(t))
	manager.uploadChunk(fileRequest{Type: "file.upload.chunk", ID: "c1", UploadID: uploadID, Data: base64.StdEncoding.EncodeToString(payload)})
	manager.finishUpload(fileRequest{Type: "file.upload.finish", ID: "f1", UploadID: uploadID})
	if !responseOK(t, writer.last(t)) {
		t.Fatalf("upload overwrite read-only failed: %#v", writer.last(t))
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != string(payload) {
		t.Fatalf("after upload target = %q, err=%v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "readonly.txt" {
		t.Fatalf("leftover files after read-only overwrite: %v", entries)
	}
}
