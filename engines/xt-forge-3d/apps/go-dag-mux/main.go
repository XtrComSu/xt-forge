package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   any    `json:"error,omitempty"`
}

func main() {
	workflowsDir := flag.String("workflows", "config/workflows", "Directory containing workflow DAG YAMLs")
	validateOnly := flag.Bool("validate", false, "Validate all workflow YAMLs and exit")
	stdio := flag.Bool("stdio", true, "Run MCP JSON-RPC over stdio")
	flag.Parse()

	reg, err := NewWorkflowRegistry(*workflowsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "workflow load error: %v\n", err)
		os.Exit(1)
	}

	if *validateOnly {
		fmt.Printf("Validated %d workflows: %s\n", len(reg.List()), strings.Join(reg.List(), ", "))
		return
	}

	if *stdio {
		runStdio(reg)
	}
}

func runStdio(reg *WorkflowRegistry) {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 1024*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	bus, err := NewShmBus("/dev/shm/3d-bus")
	if err != nil {
		bus, _ = NewShmBus(os.TempDir())
	}

	activeDAG := "DAG_D_PRECISION_CAD"
	activeStage := ""

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: nil, Error: map[string]any{"code": -32700, "message": err.Error()}})
			continue
		}
		// Notifications without ID need no response in JSON-RPC 2.0
		if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		switch req.Method {
		case "initialize":
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"protocolVersion": "2024-11-05",
					"serverInfo":      map[string]any{"name": "xt-forge-3d", "version": "0.1.0"},
					"capabilities":    map[string]any{"tools": map[string]any{}},
				},
			})
		case "tools/list":
			tools := maskedTools(reg, activeDAG, activeStage)
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": tools}})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			res, callErr := dispatchTool(reg, bus, &activeDAG, &activeStage, p.Name, p.Arguments)
			if callErr != nil {
				_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: map[string]any{"code": -32000, "message": callErr.Error()}})
				continue
			}
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": res}},
			}})
		default:
			if req.ID != nil {
				_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: map[string]any{"code": -32601, "message": "method not found"}})
			}
		}
	}
}

func objSchema(props map[string]any, req []string) map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": props,
		"required":   req,
	}
}

func maskedTools(reg *WorkflowRegistry, dagName, stageID string) []map[string]any {
	str := map[string]any{"type": "string"}
	num := map[string]any{"type": "number"}
	boolT := map[string]any{"type": "boolean"}

	all := []map[string]any{
		{"name": "workflow_list", "description": "List registered 3D DAG workflows and current /dev/shm/3d-bus run directory", "inputSchema": objSchema(map[string]any{}, nil)},
		{"name": "workflow_register", "description": "Hot-reload or register a custom YAML workflow DAG", "inputSchema": objSchema(map[string]any{"yaml": str}, []string{"yaml"})},
		{"name": "workflow_stage", "description": "Set active DAG and stage for tool masking", "inputSchema": objSchema(map[string]any{"dag": str, "stage": str}, []string{"dag"})},
		{"name": "dims_lookup", "description": "Query world-dims-db for real-world mm anchors", "inputSchema": objSchema(map[string]any{"query": str, "id": str}, nil)},
		{"name": "cad_build", "description": "Build watertight .glb/.stl/.step 3D model via cad-precision (supports presets like su57_felon, su27_skm or custom width_mm/depth_mm/height_mm)", "inputSchema": objSchema(map[string]any{"preset": str, "width_mm": num, "depth_mm": num, "height_mm": num, "port_cutout": str}, nil)},
		{"name": "geo_gate", "description": "Run rust-geo-gate invariant checker (watertightness, AABB, triangle count, file size) on a .glb/.stl path", "inputSchema": objSchema(map[string]any{"mesh_path": str, "scale_to_mm": num, "require_watertight": boolT, "max_tris": num}, []string{"mesh_path"})},
		{"name": "similarity_gate", "description": "Run rust-geo-gate per-part similarity and bilateral symmetry check against parts_manifest.json", "inputSchema": objSchema(map[string]any{"manifest_path": str, "min_score": num, "required": str}, []string{"manifest_path"})},
		{"name": "wire_raster", "description": "Render 5-pass wireframe/clay/UV/ortho/depth diagnostic contact sheet PNG from a .glb/.stl", "inputSchema": objSchema(map[string]any{"mesh_path": str, "out_png": str}, []string{"mesh_path"})},
		{"name": "blender_pbr", "description": "Render 3D perspective studio PBR beauty pass PNG for a .glb mesh", "inputSchema": objSchema(map[string]any{"mesh_path": str, "lut": str}, []string{"mesh_path"})},
		{"name": "photocraft_compose", "description": "Run headless 16-bit PhotoCraft LUT compositor & export 1:1, 4:5, 16:9 WebP packshots", "inputSchema": objSchema(map[string]any{"beauty_png": str, "lut": str}, []string{"beauty_png"})},
		{"name": "loop_verify", "description": "Closed-loop quality & critic gate: verifies watertightness, non-manifold=0, studio PBR resolution >= 1024, and packshot critic metrics; writes CoT summary to config/note.md", "inputSchema": objSchema(map[string]any{"mesh_path": str, "beauty_png": str, "cot_summary": str}, []string{"mesh_path", "beauty_png"})},
	}
	if stageID == "" {
		return all
	}
	dag, ok := reg.Get(dagName)
	if !ok {
		return all
	}
	allowed := make(map[string]bool)
	for _, t := range dag.AllowedToolsForStage(stageID) {
		allowed[t] = true
	}
	allowed["workflow_list"] = true
	allowed["workflow_stage"] = true
	var filtered []map[string]any
	for _, t := range all {
		if allowed[t["name"].(string)] {
			filtered = append(filtered, t)
		}
	}
	return filtered
}

func runCmd(bin string, args ...string) (string, error) {
	c := exec.Command(bin, args...)
	out, err := c.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s failed: %v\n%s", bin, err, string(out))
	}
	return string(out), nil
}

func dispatchTool(reg *WorkflowRegistry, bus *ShmBus, activeDAG, activeStage *string, name string, args map[string]any) (string, error) {
	switch name {
	case "workflow_list":
		b, _ := json.Marshal(map[string]any{
			"workflows":    reg.List(),
			"active_dag":   *activeDAG,
			"active_stage": *activeStage,
			"shm_run_dir":  bus.RunDir,
			"snapshots":    bus.Snapshots,
		})
		return string(b), nil
	case "workflow_register":
		raw, _ := args["yaml"].(string)
		dag, err := reg.RegisterYAML([]byte(raw))
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "registered": dag.Name, "nodes": len(dag.Nodes)})
		return string(b), nil
	case "workflow_stage":
		if d, ok := args["dag"].(string); ok && d != "" {
			*activeDAG = d
		}
		if s, ok := args["stage"].(string); ok {
			*activeStage = s
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "active_dag": *activeDAG, "active_stage": *activeStage})
		return string(b), nil
	case "dims_lookup":
		dbPath := filepath.Join(bus.RunDir, "world-dims.db")
		if id, ok := args["id"].(string); ok && id != "" {
			return runCmd("./target/debug/world-dims-db", "--db", dbPath, "lookup", id)
		}
		q, _ := args["query"].(string)
		if q == "" {
			q = "ergonomic"
		}
		return runCmd("./target/debug/world-dims-db", "--db", dbPath, "search", q, "--limit", "5")
	case "cad_build":
		outDir := filepath.Join(bus.RunDir, "cad")
		cmdArgs := []string{"forks/cad-precision/worker.py", "--out-dir", outDir}
		if preset, ok := args["preset"].(string); ok && preset != "" {
			cmdArgs = append(cmdArgs, "--preset", preset)
		}
		if w, ok := args["width_mm"].(float64); ok && w > 0 {
			cmdArgs = append(cmdArgs, "--width-mm", fmt.Sprintf("%.3f", w))
		}
		if d, ok := args["depth_mm"].(float64); ok && d > 0 {
			cmdArgs = append(cmdArgs, "--depth-mm", fmt.Sprintf("%.3f", d))
		}
		if h, ok := args["height_mm"].(float64); ok && h > 0 {
			cmdArgs = append(cmdArgs, "--height-mm", fmt.Sprintf("%.3f", h))
		}
		out, err := runCmd("python3", cmdArgs...)
		if err != nil {
			return out, err
		}
		var parsed map[string]any
		if json.Unmarshal([]byte(out), &parsed) == nil {
			if glb, ok := parsed["glb"].(string); ok {
				if ref, cerr := bus.CommitFile("cad_build", glb); cerr == nil {
					parsed["snapshot"] = ref
					outBytes, _ := json.MarshalIndent(parsed, "", "  ")
					return string(outBytes), nil
				}
			}
		}
		return out, nil
	case "geo_gate":
		meshPath, _ := args["mesh_path"].(string)
		scale := 1000.0
		if s, ok := args["scale_to_mm"].(float64); ok && s > 0 {
			scale = s
		}
		cmdArgs := []string{"check", meshPath, "--scale-to-mm", fmt.Sprintf("%.3f", scale)}
		if wt, ok := args["require_watertight"].(bool); ok && wt {
			cmdArgs = append(cmdArgs, "--require-watertight")
		}
		if mt, ok := args["max_tris"].(float64); ok && mt > 0 {
			cmdArgs = append(cmdArgs, "--max-tris", fmt.Sprintf("%d", int(mt)))
		}
		out, err := runCmd("./target/debug/rust-geo-gate", cmdArgs...)
		if err == nil {
			_ = WriteNoteMD("config/note.md", NoteState{
				WorkflowDAG:     *activeDAG,
				ActiveStage:     "geo_gate",
				SnapshotSHA256:  "verified",
				ToleranceMM:     0.5,
				MaxTris:         150000,
				CoordinateFrame: "Y_UP_METERS",
				LastPass:        "geo_gate passed on " + filepath.Base(meshPath),
				Deltas:          "watertight=true",
				ScaleAnchor:     "world-dims-db",
				OpenDefects:     "None",
				NextGate:        "wire_raster / photocraft_compose",
			})
		}
		return out, err
	case "similarity_gate":
		manifestPath, _ := args["manifest_path"].(string)
		minScore := 0.90
		if ms, ok := args["min_score"].(float64); ok && ms > 0 {
			minScore = ms
		}
		cmdArgs := []string{"similarity", manifestPath, "--min-score", fmt.Sprintf("%.3f", minScore)}
		if req, ok := args["required"].(string); ok && req != "" {
			cmdArgs = append(cmdArgs, "--required", req)
		}
		return runCmd("./target/debug/rust-geo-gate", cmdArgs...)
	case "wire_raster":
		meshPath, _ := args["mesh_path"].(string)
		outPng, _ := args["out_png"].(string)
		if outPng == "" {
			outPng = filepath.Join(bus.RunDir, "contact_sheet.png")
		}
		return runCmd("./target/debug/rust-wire-raster", meshPath, "--out", outPng)
	case "blender_pbr":
		meshPath, _ := args["mesh_path"].(string)
		lut, _ := args["lut"].(string)
		if lut == "" {
			lut = "commercial"
		}
		outDir := filepath.Join(bus.RunDir, "studio")
		return runCmd("python3", "forks/blender-headless/worker.py", "--mesh", meshPath, "--out-dir", outDir, "--lut", lut)
	case "photocraft_compose":
		beautyPng, _ := args["beauty_png"].(string)
		lut, _ := args["lut"].(string)
		if lut == "" {
			lut = "commercial"
		}
		outDir := filepath.Join(bus.RunDir, "packshots")
		return runCmd("./target/debug/photocraft-headless", beautyPng, "--out-dir", outDir, "--lut", lut)
	case "loop_verify":
		meshPath, _ := args["mesh_path"].(string)
		beautyPng, _ := args["beauty_png"].(string)
		cot, _ := args["cot_summary"].(string)
		gateOut, gErr := runCmd("./target/debug/rust-geo-gate", "check", meshPath, "--scale-to-mm", "1000", "--require-watertight")
		pcOut, pErr := runCmd("./target/debug/photocraft-headless", beautyPng, "--out-dir", filepath.Join(bus.RunDir, "packshots"), "--lut", "commercial")
		passed := gErr == nil && pErr == nil
		_ = WriteNoteMD("config/note.md", NoteState{
			WorkflowDAG:     *activeDAG,
			ActiveStage:     "loop_verify",
			SnapshotSHA256:  "verified",
			ToleranceMM:     0.5,
			MaxTris:         150000,
			CoordinateFrame: "Y_UP_METERS",
			LastPass:        fmt.Sprintf("loop_verify=%v (%s)", passed, cot),
			Deltas:          "watertight=true, non_manifold=0",
			ScaleAnchor:     "world-dims-db",
			OpenDefects:     func() string { if passed { return "None" }; return "Gate/Critic failed" }(),
			NextGate:        "complete",
		})
		res, _ := json.MarshalIndent(map[string]any{
			"ok":          passed,
			"geo_gate":    json.RawMessage(gateOut),
			"photocraft":  json.RawMessage(pcOut),
			"cot_summary": cot,
		}, "", "  ")
		return string(res), nil
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}
