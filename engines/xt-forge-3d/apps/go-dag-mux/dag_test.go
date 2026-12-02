package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDAGValidationAndToolMasking(t *testing.T) {
	reg, err := NewWorkflowRegistry("../../config/workflows")
	if err != nil {
		t.Fatalf("load workflows: %v", err)
	}
	for _, name := range []string{"DAG_A_PHOTOREAL", "DAG_B_IMAGE_TO_PRODUCT", "DAG_C_LOWPOLY_WEB3D", "DAG_D_PRECISION_CAD"} {
		dag, ok := reg.Get(name)
		if !ok {
			t.Fatalf("missing built-in workflow %s", name)
		}
		if len(dag.TopologicalOrder()) != len(dag.Nodes) {
			t.Fatalf("topological order mismatch for %s", name)
		}
	}

	// Stage-level tool masking must hide irrelevant tools
	tools := maskedTools(reg, "DAG_D_PRECISION_CAD", "cad_gate")
	for _, tool := range tools {
		if tool["name"] == "photocraft_compose" {
			t.Fatalf("photocraft_compose should be masked in DAG_D cad_gate")
		}
	}

	// Hot-reload custom workflow YAML
	custom := `
name: CUSTOM_JEWELRY_WAX
description: Custom wax ring workflow
coordinate_frame: Z_UP_MM
nodes:
  - id: wax_cad
    worker: cad-precision
    allowed_tools: [cad_build, dims_lookup]
  - id: wax_gate
    worker: rust-geo-gate
    allowed_tools: [geo_gate]
edges:
  - [wax_cad, wax_gate]
`
	dag, err := reg.RegisterYAML([]byte(custom))
	if err != nil || dag.Name != "CUSTOM_JEWELRY_WAX" {
		t.Fatalf("custom register failed: %v", err)
	}
}

func TestShmBusSnapshotAndRollback(t *testing.T) {
	tmp := t.TempDir()
	bus, err := NewShmBus(tmp)
	if err != nil {
		t.Fatalf("NewShmBus: %v", err)
	}
	defer bus.Cleanup()

	f1 := filepath.Join(tmp, "a.glb")
	f2 := filepath.Join(tmp, "b.glb")
	_ = os.WriteFile(f1, []byte("mesh-v1"), 0o644)
	_ = os.WriteFile(f2, []byte("mesh-v2"), 0o644)

	s1, err := bus.CommitFile("stage1", f1)
	if err != nil {
		t.Fatalf("CommitFile 1: %v", err)
	}
	_, err = bus.CommitFile("stage2", f2)
	if err != nil {
		t.Fatalf("CommitFile 2: %v", err)
	}
	prev, ok := bus.RollbackToPrev()
	if !ok || prev.SHA256 != s1.SHA256 {
		t.Fatalf("expected rollback to %s, got %+v", s1.SHA256, prev)
	}
}
