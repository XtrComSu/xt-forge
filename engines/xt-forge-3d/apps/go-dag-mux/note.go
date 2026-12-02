package main

import (
	"fmt"
	"os"
	"path/filepath"
)

type NoteState struct {
	WorkflowDAG     string
	ActiveStage     string
	SnapshotSHA256  string
	LockedBBoxMM    [3]float64
	ToleranceMM     float64
	MaxTris         int
	CoordinateFrame string
	LastPass        string
	Deltas          string
	ScaleAnchor     string
	OpenDefects     string
	NextGate        string
}

func WriteNoteMD(path string, st NoteState) error {
	content := fmt.Sprintf(`---
workflow_dag: %s
active_stage: %s
snapshot_sha256: %q
locked_bbox_mm: [%.2f, %.2f, %.2f]
tolerance_mm: %.3f
max_tris: %d
coordinate_frame: %s
---

# Rolling Turn Summary

- **Last Pass:** %s
- **Numerical Deltas:** %s
- **Scale Anchor:** %s
- **Open Defects:** %s
- **Next Gate:** %s
`,
		st.WorkflowDAG,
		st.ActiveStage,
		st.SnapshotSHA256,
		st.LockedBBoxMM[0], st.LockedBBoxMM[1], st.LockedBBoxMM[2],
		st.ToleranceMM,
		st.MaxTris,
		st.CoordinateFrame,
		st.LastPass,
		st.Deltas,
		st.ScaleAnchor,
		st.OpenDefects,
		st.NextGate,
	)

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
