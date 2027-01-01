package terminal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nuomiiiii/lite-agent/internal/winpath"
)

const (
	maxFileTransferSize     = int64(2 << 30)
	maxFileChunkSize        = 1 << 20
	downloadChunkSize       = 256 << 10
	binaryDownloadChunkSize = 1 << 20
	maxConcurrentUploads    = 2
	maxConcurrentDownloads  = 2
	maxPendingUploadChunks  = 8
	fileTransferVersion     = 2
)

var (
	fileWorkerCount  = 2
	fileQueueSize    = 8
	maxListJSONBytes = (2 << 20) - 128<<10
)

type fileRequest struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Path        string `json:"path,omitempty"`
	Destination string `json:"destination,omitempty"`
	UploadID    string `json:"upload_id,omitempty"`
	Data        string `json:"data,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Overwrite   bool   `json:"overwrite,omitempty"`
	Recursive   bool   `json:"recursive,omitempty"`
	Binary      bool   `json:"binary,omitempty"`
	Offset      *int   `json:"offset,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Content     string `json:"content,omitempty"`
	MaxBytes    int    `json:"max_bytes,omitempty"`
	DownloadID  string `json:"download_id,omitempty"`
}

func fileRequestOffset(request fileRequest) int {
	if request.Offset == nil || *request.Offset < 0 {
		return 0
	}
	return *request.Offset
}

type fileEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	ModifiedAt string `json:"modified_at"`
	Directory  bool   `json:"directory"`
	Symlink    bool   `json:"symlink"`
	Hidden     bool   `json:"hidden"`
	Protected  bool   `json:"protected"`
}

type uploadState struct {
	mu        sync.Mutex
	file      *os.File
	tempPath  string
	target    string
	expected  int64
	received  int64
	overwrite bool
	hash      hash.Hash
	pending   map[int64]parkedUploadChunk
}

type parkedUploadChunk struct {
	request fileRequest
	data    []byte
}

type fileTask struct {
	json   []byte
	upload *incomingUpload
}

type incomingUpload struct {
	request fileRequest
	data    []byte
}

type fileResponseWriter interface {
	writeJSON(value any) error
}

type downloadHandle struct {
	mu     sync.Mutex
	file   *os.File
	path   string
	size   int64
	closed bool
}

type fileManager struct {
	writer              fileResponseWriter
	ctx                 context.Context
	cancel              context.CancelFunc
	mu                  sync.Mutex
	uploads             map[string]*uploadState
	downloads           map[string]*downloadHandle
	jobs                chan fileTask
	closed              bool
	uploadCount         int
	reservedUploadBytes int64
	activeDownloads     int
	beforeHandle        func()
}

func newSyncFileManager(writer fileResponseWriter) *fileManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &fileManager{
		writer:    writer,
		ctx:       ctx,
		cancel:    cancel,
		uploads:   make(map[string]*uploadState),
		downloads: make(map[string]*downloadHandle),
	}
}

func newFileManager(writer fileResponseWriter) *fileManager {
	manager := newSyncFileManager(writer)
	manager.jobs = make(chan fileTask, fileQueueSize)
	for i := 0; i < fileWorkerCount; i++ {
		go manager.worker()
	}
	return manager
}

func (manager *fileManager) close() {
	manager.cancel()
	manager.mu.Lock()
	manager.closed = true
	uploads := manager.uploads
	downloads := manager.downloads
	manager.uploads = make(map[string]*uploadState)
	manager.downloads = make(map[string]*downloadHandle)
	manager.uploadCount = 0
	manager.reservedUploadBytes = 0
	manager.activeDownloads = 0
	manager.mu.Unlock()
	for _, upload := range uploads {
		upload.mu.Lock()
		_ = upload.file.Close()
		_ = removeFileAllowReadOnly(upload.tempPath)
		upload.mu.Unlock()
	}
	for _, handle := range downloads {
		if handle != nil {
			handle.mu.Lock()
			if !handle.closed && handle.file != nil {
				handle.closed = true
				_ = handle.file.Close()
			}
			handle.mu.Unlock()
		}
	}
}

func (manager *fileManager) worker() {
	for {
		select {
		case <-manager.ctx.Done():
			return
		case task, ok := <-manager.jobs:
			if !ok {
				return
			}
			if manager.beforeHandle != nil {
				manager.beforeHandle()
			}
			if task.upload != nil {
				manager.uploadChunkBytes(task.upload.request, task.upload.data)
				continue
			}
			manager.handleCtx(manager.ctx, task.json)
		}
	}
}

func (manager *fileManager) enqueue(payload []byte) {
	manager.submit(fileTask{json: append([]byte(nil), payload...)})
}

func (manager *fileManager) enqueueFileFrame(payload []byte) bool {
	frame, ok := parseUploadFrame(payload)
	if !ok {
		return false
	}
	if frame.offset > uint64(maxFileTransferSize) || frame.offset > uint64(math.MaxInt) {
		manager.respond(fileRequest{Type: "file.upload.chunk", ID: frame.requestID}, nil, errors.New("upload chunk offset mismatch"))
		return true
	}
	offset := int(frame.offset)
	manager.submit(fileTask{upload: &incomingUpload{
		request: fileRequest{
			Type:     "file.upload.chunk",
			ID:       frame.requestID,
			UploadID: frame.uploadID,
			Offset:   &offset,
		},
		data: frame.payload,
	}})
	return true
}

func (manager *fileManager) submit(task fileTask) {
	manager.mu.Lock()
	closed := manager.closed
	manager.mu.Unlock()
	if closed {
		return
	}
	select {
	case manager.jobs <- task:
	default:
		request := fileRequest{}
		if task.upload != nil {
			request = task.upload.request
		} else {
			_ = json.Unmarshal(task.json, &request)
		}
		manager.respond(request, nil, errors.New("file manager is busy"))
	}
}

func isFileMessage(messageType string) bool {
	return strings.HasPrefix(messageType, "file.")
}

func (manager *fileManager) handle(payload []byte) {
	manager.handleCtx(manager.ctx, payload)
}

func (manager *fileManager) handleCtx(ctx context.Context, payload []byte) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		var probe fileRequest
		_ = json.Unmarshal(payload, &probe)
		manager.respond(probe, nil, err)
		return
	}
	var request fileRequest
	if err := json.Unmarshal(payload, &request); err != nil || request.ID == "" {
		manager.respond(request, nil, errors.New("invalid file request"))
		return
	}
	switch request.Type {
	case "file.list":
		manager.list(request)
	case "file.roots":
		manager.roots(request)
	case "file.stat":
		manager.stat(request)
	case "file.read":
		manager.read(request)
	case "file.write":
		manager.write(ctx, request)
	case "file.mkdir":
		manager.mkdir(request)
	case "file.create":
		manager.create(request)
	case "file.rename":
		manager.rename(request)
	case "file.copy":
		manager.copy(ctx, request)
	case "file.delete":
		manager.remove(ctx, request)
	case "file.upload.start":
		manager.startUpload(request)
	case "file.upload.chunk":
		manager.uploadChunk(request)
	case "file.upload.finish":
		manager.finishUpload(request)
	case "file.upload.cancel":
		manager.cancelUpload(request)
	case "file.download":
		if !manager.tryBeginDownload() {
			_ = manager.writer.writeJSON(map[string]any{
				"type": "file.download.error", "id": request.ID, "error": "too many concurrent downloads",
			})
			return
		}
		go func() {
			defer manager.endDownload()
			manager.download(request)
		}()
	case "file.download.begin":
		manager.beginDownloadHandle(request)
	case "file.download.read":
		manager.readDownloadHandle(request)
	case "file.download.close":
		manager.closeDownloadHandle(request)
	default:
		manager.respond(request, nil, errors.New("unsupported file operation"))
	}
}

func (manager *fileManager) respond(request fileRequest, data any, err error) {
	response := map[string]any{
		"type":      "file.response",
		"id":        request.ID,
		"operation": request.Type,
		"ok":        err == nil,
	}
	if data != nil {
		response["data"] = data
	}
	if err != nil {
		response["error"] = err.Error()
	}
	_ = manager.writer.writeJSON(response)
}

func userHomeDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filesystemRoots()[0]
	}
	return home
}

func normalizeFilePath(value string) (string, error) {
	if strings.ContainsRune(value, '\x00') {
		return "", errors.New("invalid path")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return filesystemRoots()[0], nil
	}
	if runtime.GOOS == "windows" {
		if err := winpath.ValidatePath(value, false); err != nil {
			return "", err
		}
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(filesystemRoots()[0], value)
	}
	cleaned := filepath.Clean(value)
	if runtime.GOOS == "windows" {
		if err := winpath.ValidatePath(cleaned, false); err != nil {
			return "", err
		}
		if err := winpath.RejectReparsePoints(cleaned, false); err != nil {
			return "", err
		}
	}
	return cleaned, nil
}

func parentFilePath(path string) string {
	cleaned := filepath.Clean(path)
	parent := filepath.Dir(cleaned)
	if parent == cleaned {
		return ""
	}
	return parent
}

func isFilesystemRoot(path string) bool {
	cleaned := filepath.Clean(path)
	if filepath.Dir(cleaned) == cleaned {
		return true
	}
	for _, root := range filesystemRoots() {
		if strings.EqualFold(cleaned, filepath.Clean(root)) {
			return true
		}
	}
	return false
}

func (manager *fileManager) list(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	if runtime.GOOS == "windows" {
		if err := winpath.RejectReparsePoints(path, true); err != nil {
			manager.respond(request, nil, err)
			return
		}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	result := make([]fileEntry, 0, len(entries))
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		fullPath := filepath.Join(path, entry.Name())
		result = append(result, fileEntry{
			Name:       entry.Name(),
			Path:       fullPath,
			Size:       info.Size(),
			Mode:       info.Mode().String(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
			Directory:  entry.IsDir(),
			Symlink:    entry.Type()&os.ModeSymlink != 0,
			Hidden:     strings.HasPrefix(entry.Name(), "."),
			Protected:  false,
		})
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].Directory != result[right].Directory {
			return result[left].Directory
		}
		return strings.ToLower(result[left].Name) < strings.ToLower(result[right].Name)
	})
	total := len(result)
	offset := fileRequestOffset(request)
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	page := result[offset:]
	if request.Limit > 0 && request.Limit < len(page) {
		page = page[:request.Limit]
	}
	parent := parentFilePath(path)
	page, truncated := fitFileListEntries(path, parent, offset, total, page)
	data := map[string]any{
		"path":      path,
		"parent":    parent,
		"roots":     filesystemRoots(),
		"entries":   page,
		"offset":    offset,
		"total":     total,
		"truncated": truncated,
	}
	var listErr error
	if truncated {
		listErr = errors.New("directory listing truncated")
	}
	manager.respond(request, data, listErr)
}

func fitFileListEntries(path, parent string, offset, total int, entries []fileEntry) ([]fileEntry, bool) {
	truncated := false
	for {
		payload := map[string]any{
			"path":      path,
			"parent":    parent,
			"roots":     filesystemRoots(),
			"entries":   entries,
			"offset":    offset,
			"total":     total,
			"truncated": truncated,
		}
		encoded, err := json.Marshal(payload)
		if err == nil && len(encoded) <= maxListJSONBytes {
			return entries, truncated
		}
		if len(entries) == 0 {
			return entries, true
		}
		truncated = true
		next := len(entries) - 1
		if len(encoded) > 0 {
			shrunk := len(entries) * maxListJSONBytes / len(encoded)
			if shrunk < next {
				next = shrunk
			}
		}
		if next < 0 {
			next = 0
		}
		if next >= len(entries) {
			next = len(entries) - 1
		}
		entries = entries[:next]
	}
}

func (manager *fileManager) mkdir(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err == nil && runtime.GOOS == "windows" {
		err = winpath.RejectReparsePoints(path, true)
	}
	if err == nil {
		if request.Recursive {
			err = os.MkdirAll(path, 0o755)
		} else {
			err = os.Mkdir(path, 0o755)
		}
	}
	manager.respond(request, nil, err)
}

func (manager *fileManager) roots(request fileRequest) {
	manager.respond(request, map[string]any{
		"home":      userHomeDirectory(),
		"roots":     filesystemRoots(),
		"separator": pathSeparator(),
	}, nil)
}

func (manager *fileManager) stat(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	manager.respond(request, fileEntry{
		Name:       info.Name(),
		Path:       path,
		Size:       info.Size(),
		Mode:       info.Mode().String(),
		ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
		Directory:  info.IsDir(),
		Symlink:    info.Mode()&os.ModeSymlink != 0,
		Hidden:     strings.HasPrefix(info.Name(), "."),
	}, nil)
}

func openVerifiedRegularFile(path string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if linfo.IsDir() {
		return nil, nil, errors.New("path is a directory")
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("only regular files can be opened")
	}
	file, err := openRegularFileNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = file.Close()
		return nil, nil, errors.New("only regular files can be opened")
	}
	return file, finfo, nil
}

func (manager *fileManager) read(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	file, info, err := openVerifiedRegularFile(path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	defer file.Close()
	offset := int64(fileRequestOffset(request))
	if offset < 0 {
		offset = 0
	}
	maxBytes := request.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 64 << 10
	}
	if maxBytes > 256<<10 {
		maxBytes = 256 << 10
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		manager.respond(request, nil, err)
		return
	}
	buf := make([]byte, maxBytes)
	n, err := io.ReadFull(file, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
		buf = buf[:n]
	} else if err != nil {
		manager.respond(request, nil, err)
		return
	} else {
		buf = buf[:n]
	}
	encoding := strings.ToLower(strings.TrimSpace(request.Encoding))
	payload := map[string]any{
		"path":     path,
		"offset":   offset,
		"bytes":    len(buf),
		"size":     info.Size(),
		"next":     offset + int64(len(buf)),
		"eof":      offset+int64(len(buf)) >= info.Size(),
		"encoding": encoding,
	}
	if encoding == "base64" || !isMostlyText(buf) {
		payload["encoding"] = "base64"
		payload["content"] = base64.StdEncoding.EncodeToString(buf)
	} else {
		payload["encoding"] = "utf-8"
		payload["content"] = string(buf)
	}
	manager.respond(request, payload, nil)
}

func (manager *fileManager) write(ctx context.Context, request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	if isFilesystemRoot(path) {
		manager.respond(request, nil, errors.New("filesystem roots cannot be overwritten"))
		return
	}
	if err := validateUploadTarget(path, request.Overwrite); err != nil {
		manager.respond(request, nil, err)
		return
	}
	var existingPerm fs.FileMode
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() {
		existingPerm = info.Mode().Perm()
	}
	content := []byte(request.Content)
	if strings.EqualFold(strings.TrimSpace(request.Encoding), "base64") {
		content, err = base64.StdEncoding.DecodeString(request.Content)
		if err != nil {
			manager.respond(request, nil, err)
			return
		}
	}
	if int64(len(content)) > 256<<10 {
		manager.respond(request, nil, errors.New("file is too large for a single write"))
		return
	}
	if err := ctx.Err(); err != nil {
		manager.respond(request, nil, err)
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		manager.respond(request, nil, err)
		return
	}
	if !request.Overwrite {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				manager.respond(request, nil, errors.New("file already exists"))
				return
			}
			manager.respond(request, nil, err)
			return
		}
		if _, err := f.Write(content); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			manager.respond(request, nil, err)
			return
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			manager.respond(request, nil, err)
			return
		}
		manager.respond(request, map[string]any{"path": path, "bytes": len(content)}, nil)
		return
	}
	tmp, err := os.CreateTemp(dir, ".lite-write-*")
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = removeFileAllowReadOnly(tmpName)
		manager.respond(request, nil, err)
		return
	}
	deferReadOnlyPerm := existingPerm != 0 && runtime.GOOS == "windows" && existingPerm&0o200 == 0
	if existingPerm != 0 && !deferReadOnlyPerm {
		_ = tmp.Chmod(existingPerm)
	}
	if err = tmp.Close(); err != nil {
		_ = removeFileAllowReadOnly(tmpName)
		manager.respond(request, nil, err)
		return
	}
	if err = validateUploadTarget(path, true); err != nil {
		_ = removeFileAllowReadOnly(tmpName)
		manager.respond(request, nil, err)
		return
	}
	if err = replaceUploadedFile(tmpName, path, true); err != nil {
		_ = removeFileAllowReadOnly(tmpName)
		manager.respond(request, nil, err)
		return
	}
	if deferReadOnlyPerm {
		_ = os.Chmod(path, existingPerm)
	}
	manager.respond(request, map[string]any{"path": path, "bytes": len(content)}, nil)
}

func isMostlyText(buf []byte) bool {
	if len(buf) == 0 {
		return true
	}
	for _, b := range buf {
		if b == 0 {
			return false
		}
	}
	return true
}

func (manager *fileManager) create(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err == nil {
		var file *os.File
		file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	manager.respond(request, nil, err)
}

func (manager *fileManager) rename(request fileRequest) {
	source, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	if isFilesystemRoot(source) {
		manager.respond(request, nil, errors.New("filesystem roots cannot be renamed"))
		return
	}
	destination, err := normalizeFilePath(request.Destination)
	if err == nil {
		if _, statErr := os.Lstat(destination); statErr == nil {
			err = errors.New("destination already exists")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			err = statErr
		}
	}
	if err == nil {
		err = os.Rename(source, destination)
	}
	manager.respond(request, nil, err)
}

func (manager *fileManager) copy(ctx context.Context, request fileRequest) {
	source, err := normalizeFilePath(request.Path)
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	destination, err := normalizeFilePath(request.Destination)
	if err == nil {
		err = copyPathCtx(ctx, source, destination)
	}
	manager.respond(request, nil, err)
}

func copyPathCtx(ctx context.Context, source, destination string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if isFilesystemRoot(source) || isFilesystemRoot(destination) {
		return errors.New("filesystem roots cannot be copied")
	}
	sourceInfo, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if sourceInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("symbolic links cannot be copied")
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if hasSymlink, err := pathHasSymlink(source); err != nil {
		return err
	} else if hasSymlink {
		return errors.New("paths containing symbolic links cannot be copied")
	}
	if hasSymlink, err := pathHasSymlink(filepath.Dir(destination)); err != nil {
		return err
	} else if hasSymlink {
		return errors.New("copy destinations cannot use symbolic links")
	}
	resolvedSource, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	resolvedDestination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if sourceInfo.IsDir() {
		if pathContains(resolvedSource, resolvedDestination) {
			return errors.New("a directory cannot be copied into itself")
		}
		if err := validateCopyDirectory(source); err != nil {
			return err
		}
		return copyDirectory(ctx, source, destination)
	}
	if !sourceInfo.Mode().IsRegular() {
		return errors.New("only regular files and directories can be copied")
	}
	return copyRegularFile(ctx, source, destination, sourceInfo.Mode().Perm())
}

func pathHasSymlink(path string) (bool, error) {
	current, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	for {
		info, err := os.Lstat(current)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return false, err
			}
		} else if info.Mode()&os.ModeSymlink != 0 {
			return true, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false, nil
		}
		current = parent
	}
}

func pathContains(parent, child string) bool {
	if runtime.GOOS == "windows" {
		parent = strings.ToLower(parent)
		child = strings.ToLower(child)
	}
	relative, err := filepath.Rel(parent, child)
	if err != nil || filepath.IsAbs(relative) {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

func validateCopyDirectory(source string) error {
	return filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if runtime.GOOS == "windows" {
			if err := winpath.RejectReparsePoints(current, true); err != nil {
				return err
			}
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("directories containing symbolic links cannot be copied")
		}
		if entry.Type()&fs.ModeIrregular != 0 {
			return errors.New("directories containing special files cannot be copied")
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return errors.New("directories containing special files cannot be copied")
		}
		return nil
	})
}

func copyDirectory(ctx context.Context, source, destination string) (err error) {
	if runtime.GOOS == "windows" {
		if err := winpath.RejectReparsePoints(source, true); err != nil {
			return err
		}
	}
	sourceInfo, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if sourceInfo.Mode()&(os.ModeSymlink|fs.ModeIrregular) != 0 || !sourceInfo.IsDir() {
		return errors.New("only regular directories can be copied")
	}
	if err := os.Mkdir(destination, sourceInfo.Mode().Perm()); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			err = errors.Join(err, os.RemoveAll(destination))
		}
	}()
	err = filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if runtime.GOOS == "windows" {
			if err := winpath.RejectReparsePoints(current, true); err != nil {
				return err
			}
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("directories containing symbolic links cannot be copied")
		}
		if entry.Type()&fs.ModeIrregular != 0 {
			return errors.New("directories containing special files cannot be copied")
		}
		if current == source {
			return nil
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return errors.New("directories containing special files cannot be copied")
		}
		relative, err := filepath.Rel(source, current)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Mkdir(target, info.Mode().Perm())
		}
		return copyRegularFile(ctx, current, target, info.Mode().Perm())
	})
	if err != nil {
		return err
	}
	complete = true
	return nil
}

func copyRegularFile(ctx context.Context, source, destination string, mode fs.FileMode) (err error) {
	input, _, err := openVerifiedRegularFile(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		err = errors.Join(err, output.Close())
		if !complete {
			err = errors.Join(err, os.Remove(destination))
		}
	}()
	if _, err = copyWithContext(ctx, output, input); err != nil {
		return err
	}
	if err = output.Sync(); err != nil {
		return err
	}
	complete = true
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			w, writeErr := dst.Write(buf[:n])
			written += int64(w)
			if writeErr != nil {
				return written, writeErr
			}
		}
		if readErr == io.EOF {
			return written, nil
		}
		if readErr != nil {
			return written, readErr
		}
	}
}

func (manager *fileManager) remove(ctx context.Context, request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	if err == nil && isFilesystemRoot(path) {
		err = errors.New("filesystem roots cannot be deleted")
	}
	if err == nil {
		if info, statErr := os.Lstat(path); statErr != nil {
			err = statErr
		} else if info.IsDir() && !request.Recursive {
			err = errors.New("directory deletion requires recursive confirmation")
		}
	}
	if err == nil {
		if err := ctx.Err(); err != nil {
			manager.respond(request, nil, err)
			return
		}
		if request.Recursive {
			err = os.RemoveAll(path)
		} else {
			err = os.Remove(path)
		}
	}
	manager.respond(request, nil, err)
}

func newTransferID() (string, error) {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func (manager *fileManager) beginDownloadHandle(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	var file *os.File
	var info os.FileInfo
	if err == nil {
		file, info, err = openVerifiedRegularFile(path)
	}
	if err == nil && info.Size() > maxFileTransferSize {
		_ = file.Close()
		err = fmt.Errorf("file exceeds the %d byte transfer limit", maxFileTransferSize)
	}
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	downloadID := strings.TrimSpace(request.DownloadID)
	if downloadID == "" {
		downloadID, err = newTransferID()
		if err != nil {
			_ = file.Close()
			manager.respond(request, nil, err)
			return
		}
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		_ = file.Close()
		manager.respond(request, nil, errors.New("file manager is closed"))
		return
	}
	if len(manager.downloads) >= maxConcurrentDownloads {
		manager.mu.Unlock()
		_ = file.Close()
		manager.respond(request, nil, errors.New("too many concurrent downloads"))
		return
	}
	existing := manager.downloads[downloadID]
	manager.downloads[downloadID] = &downloadHandle{file: file, path: path, size: info.Size()}
	manager.mu.Unlock()
	if existing != nil {
		existing.mu.Lock()
		if !existing.closed && existing.file != nil {
			existing.closed = true
			_ = existing.file.Close()
		}
		existing.mu.Unlock()
	}
	manager.respond(request, map[string]any{
		"download_id": downloadID,
		"path":        path,
		"size":        info.Size(),
	}, nil)
}

func (manager *fileManager) readDownloadHandle(request fileRequest) {
	manager.mu.Lock()
	handle := manager.downloads[strings.TrimSpace(request.DownloadID)]
	manager.mu.Unlock()
	if handle == nil {
		manager.respond(request, nil, errors.New("download session not found"))
		return
	}
	offset := int64(fileRequestOffset(request))
	if offset < 0 {
		offset = 0
	}
	maxBytes := request.MaxBytes
	if maxBytes <= 0 || maxBytes > maxFileChunkSize {
		maxBytes = maxFileChunkSize
	}
	buf := make([]byte, maxBytes)
	handle.mu.Lock()
	if handle.closed || handle.file == nil {
		handle.mu.Unlock()
		manager.respond(request, nil, errors.New("download session not found"))
		return
	}
	n, err := handle.file.ReadAt(buf, offset)
	handle.mu.Unlock()
	if err == io.EOF {
		err = nil
		buf = buf[:n]
	} else if err != nil {
		manager.respond(request, nil, err)
		return
	} else {
		buf = buf[:n]
	}
	manager.respond(request, map[string]any{
		"download_id": request.DownloadID,
		"path":        handle.path,
		"offset":      offset,
		"bytes":       len(buf),
		"size":        handle.size,
		"next":        offset + int64(len(buf)),
		"eof":         offset+int64(len(buf)) >= handle.size,
		"encoding":    "base64",
		"content":     base64.StdEncoding.EncodeToString(buf),
	}, nil)
}

func (manager *fileManager) closeDownloadHandle(request fileRequest) {
	downloadID := strings.TrimSpace(request.DownloadID)
	manager.mu.Lock()
	handle := manager.downloads[downloadID]
	delete(manager.downloads, downloadID)
	manager.mu.Unlock()
	if handle == nil {
		manager.respond(request, nil, errors.New("download session not found"))
		return
	}
	handle.mu.Lock()
	if !handle.closed && handle.file != nil {
		handle.closed = true
		_ = handle.file.Close()
	}
	handle.mu.Unlock()
	manager.respond(request, map[string]any{"download_id": downloadID, "closed": true}, nil)
}

func (manager *fileManager) tryBeginDownload() bool {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed || manager.activeDownloads >= maxConcurrentDownloads {
		return false
	}
	manager.activeDownloads++
	return true
}

func (manager *fileManager) endDownload() {
	manager.mu.Lock()
	if manager.activeDownloads > 0 {
		manager.activeDownloads--
	}
	manager.mu.Unlock()
}

func (manager *fileManager) releaseUploadReservationLocked(size int64) {
	manager.uploadCount--
	manager.reservedUploadBytes -= size
	if manager.uploadCount < 0 {
		manager.uploadCount = 0
	}
	if manager.reservedUploadBytes < 0 {
		manager.reservedUploadBytes = 0
	}
}

func (manager *fileManager) forgetUploadLocked(uploadID string) *uploadState {
	upload := manager.uploads[uploadID]
	if upload == nil {
		return nil
	}
	delete(manager.uploads, uploadID)
	manager.releaseUploadReservationLocked(upload.expected)
	return upload
}

func (manager *fileManager) startUpload(request fileRequest) {
	target, err := normalizeFilePath(request.Path)
	if err == nil {
		err = validateUploadTarget(target, request.Overwrite)
	}
	if err == nil && (request.Size < 0 || request.Size > maxFileTransferSize) {
		err = fmt.Errorf("file exceeds the %d byte transfer limit", maxFileTransferSize)
	}
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	tempFile, err := os.CreateTemp(filepath.Dir(target), ".lite-upload-*")
	if err != nil {
		manager.respond(request, nil, err)
		return
	}
	_ = tempFile.Chmod(0o600)
	uploadID, err := newTransferID()
	if err != nil {
		_ = tempFile.Close()
		_ = os.Remove(tempFile.Name())
		manager.respond(request, nil, err)
		return
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		_ = tempFile.Close()
		_ = os.Remove(tempFile.Name())
		manager.respond(request, nil, errors.New("file manager is closed"))
		return
	}
	if manager.uploadCount >= maxConcurrentUploads {
		manager.mu.Unlock()
		_ = tempFile.Close()
		_ = os.Remove(tempFile.Name())
		manager.respond(request, nil, errors.New("too many concurrent uploads"))
		return
	}
	if manager.reservedUploadBytes+request.Size > maxFileTransferSize {
		manager.mu.Unlock()
		_ = tempFile.Close()
		_ = os.Remove(tempFile.Name())
		manager.respond(request, nil, errors.New("session upload size exceeds the transfer limit"))
		return
	}
	manager.uploadCount++
	manager.reservedUploadBytes += request.Size
	manager.uploads[uploadID] = &uploadState{
		file: tempFile, tempPath: tempFile.Name(), target: target,
		expected: request.Size, overwrite: request.Overwrite, hash: sha256.New(),
	}
	manager.mu.Unlock()
	manager.respond(request, map[string]any{"upload_id": uploadID}, nil)
}

func (manager *fileManager) uploadChunk(request fileRequest) {
	data, err := base64.StdEncoding.DecodeString(request.Data)
	if err != nil {
		manager.respond(request, nil, errors.New("invalid upload chunk"))
		return
	}
	manager.uploadChunkBytes(request, data)
}

type uploadChunkResult struct {
	request  fileRequest
	received int64
	err      error
}

func (manager *fileManager) uploadChunkBytes(request fileRequest, data []byte) {
	manager.mu.Lock()
	upload := manager.uploads[request.UploadID]
	manager.mu.Unlock()
	if upload == nil {
		manager.respond(request, nil, errors.New("upload session not found"))
		return
	}
	if len(data) == 0 {
		manager.respond(request, nil, errors.New("upload chunk is empty"))
		return
	}
	if len(data) > maxFileChunkSize {
		manager.respond(request, nil, errors.New("upload chunk is too large"))
		return
	}

	upload.mu.Lock()
	results := manager.acceptUploadChunkLocked(upload, request, data)
	upload.mu.Unlock()
	for _, result := range results {
		if result.err != nil {
			manager.respond(result.request, nil, result.err)
			continue
		}
		manager.respond(result.request, map[string]any{"received": result.received}, nil)
	}
}

func (manager *fileManager) acceptUploadChunkLocked(upload *uploadState, request fileRequest, data []byte) []uploadChunkResult {
	offset := upload.received
	if request.Offset != nil {
		if *request.Offset < 0 {
			return []uploadChunkResult{{request: request, err: errors.New("upload chunk offset mismatch")}}
		}
		offset = int64(*request.Offset)
	}
	if offset < upload.received || offset+int64(len(data)) > upload.expected {
		message := "upload chunk offset mismatch"
		if offset >= upload.received {
			message = "upload exceeds declared size"
		}
		return []uploadChunkResult{{request: request, err: errors.New(message)}}
	}
	if offset > upload.received {
		if upload.pending == nil {
			upload.pending = map[int64]parkedUploadChunk{}
		}
		if _, exists := upload.pending[offset]; exists || len(upload.pending) >= maxPendingUploadChunks {
			return []uploadChunkResult{{request: request, err: errors.New("upload chunk offset mismatch")}}
		}
		upload.pending[offset] = parkedUploadChunk{request: request, data: append([]byte(nil), data...)}
		return nil
	}

	results := make([]uploadChunkResult, 0, 1+len(upload.pending))
	if err := writeUploadChunkLocked(upload, data); err != nil {
		return []uploadChunkResult{{request: request, err: err}}
	}
	results = append(results, uploadChunkResult{request: request, received: upload.received})
	for {
		parked, ok := upload.pending[upload.received]
		if !ok {
			break
		}
		delete(upload.pending, upload.received)
		if err := writeUploadChunkLocked(upload, parked.data); err != nil {
			results = append(results, uploadChunkResult{request: parked.request, err: err})
			break
		}
		results = append(results, uploadChunkResult{request: parked.request, received: upload.received})
	}
	return results
}

func writeUploadChunkLocked(upload *uploadState, data []byte) error {
	if _, err := upload.file.Write(data); err != nil {
		return err
	}
	upload.received += int64(len(data))
	_, _ = upload.hash.Write(data)
	return nil
}

func (manager *fileManager) finishUpload(request fileRequest) {
	manager.mu.Lock()
	upload := manager.forgetUploadLocked(request.UploadID)
	manager.mu.Unlock()
	if upload == nil {
		manager.respond(request, nil, errors.New("upload session not found"))
		return
	}
	upload.mu.Lock()
	defer upload.mu.Unlock()
	cleanup := true
	defer func() {
		if cleanup {
			_ = upload.file.Close()
			_ = removeFileAllowReadOnly(upload.tempPath)
		}
	}()
	if upload.received != upload.expected {
		manager.respond(request, nil, errors.New("uploaded size does not match declared size"))
		return
	}
	actualHash := hex.EncodeToString(upload.hash.Sum(nil))
	if request.SHA256 != "" && !strings.EqualFold(request.SHA256, actualHash) {
		manager.respond(request, nil, errors.New("uploaded file checksum mismatch"))
		return
	}
	if err := validateUploadTarget(upload.target, upload.overwrite); err != nil {
		manager.respond(request, nil, err)
		return
	}
	var targetPerm fs.FileMode
	deferReadOnlyPerm := false
	if existingInfo, statErr := os.Lstat(upload.target); statErr == nil && existingInfo.Mode().IsRegular() {
		targetPerm = existingInfo.Mode().Perm()
		if runtime.GOOS == "windows" && targetPerm&0o200 == 0 {
			deferReadOnlyPerm = true
		} else {
			_ = upload.file.Chmod(targetPerm)
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		_ = upload.file.Chmod(0o644)
	}
	if err := upload.file.Sync(); err != nil {
		manager.respond(request, nil, err)
		return
	}
	if err := upload.file.Close(); err != nil {
		manager.respond(request, nil, err)
		return
	}
	if err := validateUploadTarget(upload.target, upload.overwrite); err != nil {
		manager.respond(request, nil, err)
		return
	}
	if err := replaceUploadedFile(upload.tempPath, upload.target, upload.overwrite); err != nil {
		manager.respond(request, nil, err)
		return
	}
	if deferReadOnlyPerm {
		_ = os.Chmod(upload.target, targetPerm)
	}
	cleanup = false
	manager.respond(request, map[string]any{"sha256": actualHash, "size": upload.received}, nil)
}

func (manager *fileManager) cancelUpload(request fileRequest) {
	manager.mu.Lock()
	upload := manager.forgetUploadLocked(request.UploadID)
	manager.mu.Unlock()
	if upload == nil {
		manager.respond(request, nil, errors.New("upload session not found"))
		return
	}
	upload.mu.Lock()
	_ = upload.file.Close()
	_ = removeFileAllowReadOnly(upload.tempPath)
	upload.mu.Unlock()
	manager.respond(request, nil, nil)
}

func removeFileAllowReadOnly(path string) error {
	if path == "" {
		return nil
	}
	var origPerm fs.FileMode
	var haveOrigPerm bool
	if runtime.GOOS == "windows" {
		if info, statErr := os.Lstat(path); statErr == nil {
			origPerm = info.Mode().Perm()
			haveOrigPerm = true
		}
	}
	if err := os.Remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	} else if runtime.GOOS != "windows" {
		return err
	}
	_ = os.Chmod(path, 0o600)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		if haveOrigPerm {
			_ = os.Chmod(path, origPerm)
		}
		return err
	}
	return nil
}

func replaceUploadedFile(tempPath, target string, overwrite bool) error {
	if !overwrite {
		return linkOrRenameNewFile(tempPath, target)
	}
	if runtime.GOOS != "windows" {
		return os.Rename(tempPath, target)
	}
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		return os.Rename(tempPath, target)
	} else if err != nil {
		return err
	}
	backupID, err := newTransferID()
	if err != nil {
		return err
	}
	backup := filepath.Join(filepath.Dir(target), ".lite-backup-"+backupID)
	if err := os.Rename(target, backup); err != nil {
		return err
	}
	if err := os.Rename(tempPath, target); err != nil {
		restoreErr := os.Rename(backup, target)
		return errors.Join(err, restoreErr)
	}
	_ = removeFileAllowReadOnly(backup)
	return nil
}

func validateUploadTarget(target string, overwrite bool) error {
	if runtime.GOOS == "windows" {
		if err := winpath.RejectReparsePoints(target, true); err != nil {
			return err
		}
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("upload target must be a regular file")
	}
	if !overwrite {
		return errors.New("destination already exists")
	}
	return nil
}

func (manager *fileManager) download(request fileRequest) {
	path, err := normalizeFilePath(request.Path)
	var file *os.File
	var info os.FileInfo
	if err == nil {
		file, info, err = openVerifiedRegularFile(path)
	}
	if err == nil && info.Size() > maxFileTransferSize {
		_ = file.Close()
		err = fmt.Errorf("file exceeds the %d byte transfer limit", maxFileTransferSize)
	}
	if err != nil {
		_ = manager.writer.writeJSON(map[string]any{
			"type": "file.download.error", "id": request.ID, "error": err.Error(),
		})
		return
	}
	defer file.Close()
	_ = manager.writer.writeJSON(map[string]any{
		"type": "file.download.begin", "id": request.ID,
		"name": filepath.Base(path), "size": info.Size(),
	})
	hasher := sha256.New()
	binaryWriter, binary := manager.writer.(interface{ writeBinary([]byte) error })
	chunkSize := downloadChunkSize
	if request.Binary && binary {
		chunkSize = binaryDownloadChunkSize
	} else {
		binary = false
	}
	buffer := make([]byte, chunkSize)
	sequence := 0
	for {
		select {
		case <-manager.ctx.Done():
			return
		default:
		}
		count, readErr := file.Read(buffer)
		if count > 0 {
			_, _ = hasher.Write(buffer[:count])
			var err error
			if binary {
				var frame []byte
				frame, err = encodeDownloadFrame(request.ID, uint64(sequence), buffer[:count])
				if err == nil {
					err = binaryWriter.writeBinary(frame)
				}
			} else {
				err = manager.writer.writeJSON(map[string]any{
					"type": "file.download.chunk", "id": request.ID, "sequence": sequence,
					"data": base64.StdEncoding.EncodeToString(buffer[:count]),
				})
			}
			if err != nil {
				return
			}
			sequence++
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = manager.writer.writeJSON(map[string]any{"type": "file.download.error", "id": request.ID, "error": readErr.Error()})
			return
		}
	}
	_ = manager.writer.writeJSON(map[string]any{
		"type": "file.download.end", "id": request.ID,
		"sha256": hex.EncodeToString(hasher.Sum(nil)),
	})
}
