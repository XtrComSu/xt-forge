package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

type SnapshotRef struct {
	ID       string `json:"id"`
	Stage    string `json:"stage"`
	SHA256   string `json:"sha256"`
	Path     string `json:"path"`
	Ext      string `json:"ext"`
	ByteSize int64  `json:"byte_size"`
}

type ShmBus struct {
	mu        sync.Mutex
	RunID     string
	RunDir    string
	Snapshots []SnapshotRef
}

func NewShmBus(baseDir string) (*ShmBus, error) {
	if baseDir == "" {
		baseDir = "/dev/shm/3d-bus"
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	runID := "run_" + hex.EncodeToString(b[:])
	runDir := filepath.Join(baseDir, runID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return nil, err
	}
	return &ShmBus{RunID: runID, RunDir: runDir}, nil
}

func (s *ShmBus) CommitFile(stage, srcPath string) (SnapshotRef, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return SnapshotRef{}, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return SnapshotRef{}, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	ext := filepath.Ext(srcPath)
	if ext == "" {
		ext = ".bin"
	}
	dstName := fmt.Sprintf("snap_%s%s", sum[:16], ext)
	dstPath := filepath.Join(s.RunDir, dstName)

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return SnapshotRef{}, err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return SnapshotRef{}, err
	}
	if _, err := io.Copy(out, f); err != nil {
		out.Close()
		return SnapshotRef{}, err
	}
	out.Close()

	ref := SnapshotRef{
		ID:       fmt.Sprintf("snap_%d_%s", len(s.Snapshots), sum[:8]),
		Stage:    stage,
		SHA256:   sum,
		Path:     dstPath,
		Ext:      ext,
		ByteSize: n,
	}
	s.mu.Lock()
	s.Snapshots = append(s.Snapshots, ref)
	s.mu.Unlock()
	return ref, nil
}

func (s *ShmBus) RollbackToPrev() (SnapshotRef, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Snapshots) < 2 {
		if len(s.Snapshots) == 1 {
			return s.Snapshots[0], true
		}
		return SnapshotRef{}, false
	}
	s.Snapshots = s.Snapshots[:len(s.Snapshots)-1]
	return s.Snapshots[len(s.Snapshots)-1], true
}

func (s *ShmBus) Cleanup() {
	_ = os.RemoveAll(s.RunDir)
}
