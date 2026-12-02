package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

type GateConfig struct {
	MaxDeltaMM        *float64 `yaml:"max_delta_mm,omitempty" json:"max_delta_mm,omitempty"`
	MinIoU            *float64 `yaml:"min_iou,omitempty" json:"min_iou,omitempty"`
	MaxTris           *int     `yaml:"max_tris,omitempty" json:"max_tris,omitempty"`
	MaxDrawCalls      *int     `yaml:"max_draw_calls,omitempty" json:"max_draw_calls,omitempty"`
	MaxGlbMB          *float64 `yaml:"max_glb_mb,omitempty" json:"max_glb_mb,omitempty"`
	RequireWatertight *bool    `yaml:"require_watertight,omitempty" json:"require_watertight,omitempty"`
	MinWallMM         *float64 `yaml:"min_wall_mm,omitempty" json:"min_wall_mm,omitempty"`
	MinQuadRatio      *float64 `yaml:"min_quad_ratio,omitempty" json:"min_quad_ratio,omitempty"`
}

type DagNode struct {
	ID           string      `yaml:"id" json:"id"`
	Worker       string      `yaml:"worker" json:"worker"`
	AllowedTools []string    `yaml:"allowed_tools" json:"allowed_tools"`
	Inputs       []string    `yaml:"inputs,omitempty" json:"inputs,omitempty"`
	Outputs      []string    `yaml:"outputs,omitempty" json:"outputs,omitempty"`
	Gates        *GateConfig `yaml:"gates,omitempty" json:"gates,omitempty"`
	OnFail       string      `yaml:"on_fail,omitempty" json:"on_fail,omitempty"`
}

type WorkflowDAG struct {
	Name            string      `yaml:"name" json:"name"`
	Description     string      `yaml:"description" json:"description"`
	CoordinateFrame string      `yaml:"coordinate_frame" json:"coordinate_frame"`
	Nodes           []DagNode   `yaml:"nodes" json:"nodes"`
	ParallelGroups  [][]string  `yaml:"parallel_groups,omitempty" json:"parallel_groups,omitempty"`
	Edges           [][2]string `yaml:"edges" json:"edges"`
}

type WorkflowRegistry struct {
	mu        sync.RWMutex
	dir       string
	workflows map[string]WorkflowDAG
}

func NewWorkflowRegistry(dir string) (*WorkflowRegistry, error) {
	r := &WorkflowRegistry{
		dir:       dir,
		workflows: make(map[string]WorkflowDAG),
	}
	if dir != "" {
		if err := r.Reload(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *WorkflowRegistry) Reload() error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return err
	}
	loaded := make(map[string]WorkflowDAG)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(ent.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(r.dir, ent.Name()))
		if err != nil {
			return err
		}
		dag, err := ParseAndValidateDAG(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", ent.Name(), err)
		}
		loaded[dag.Name] = dag
	}
	r.mu.Lock()
	r.workflows = loaded
	r.mu.Unlock()
	return nil
}

func (r *WorkflowRegistry) RegisterYAML(raw []byte) (WorkflowDAG, error) {
	dag, err := ParseAndValidateDAG(raw)
	if err != nil {
		return WorkflowDAG{}, err
	}
	r.mu.Lock()
	r.workflows[dag.Name] = dag
	r.mu.Unlock()
	return dag, nil
}

func (r *WorkflowRegistry) Get(name string) (WorkflowDAG, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.workflows[name]
	return d, ok
}

func (r *WorkflowRegistry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.workflows))
	for k := range r.workflows {
		out = append(out, k)
	}
	return out
}

func ParseAndValidateDAG(raw []byte) (WorkflowDAG, error) {
	var dag WorkflowDAG
	if err := yaml.Unmarshal(raw, &dag); err != nil {
		return dag, err
	}
	if dag.Name == "" || len(dag.Nodes) == 0 {
		return dag, fmt.Errorf("workflow must have name and at least one node")
	}
	nodeSet := make(map[string]bool, len(dag.Nodes))
	inDeg := make(map[string]int, len(dag.Nodes))
	adj := make(map[string][]string, len(dag.Nodes))
	for _, n := range dag.Nodes {
		if n.ID == "" {
			return dag, fmt.Errorf("node missing id")
		}
		if nodeSet[n.ID] {
			return dag, fmt.Errorf("duplicate node id: %s", n.ID)
		}
		nodeSet[n.ID] = true
		inDeg[n.ID] = 0
	}
	for _, e := range dag.Edges {
		if !nodeSet[e[0]] || !nodeSet[e[1]] {
			return dag, fmt.Errorf("edge [%s -> %s] references unknown node", e[0], e[1])
		}
		adj[e[0]] = append(adj[e[0]], e[1])
		inDeg[e[1]]++
	}
	// Kahn's algorithm to reject cycles
	var q []string
	for id, d := range inDeg {
		if d == 0 {
			q = append(q, id)
		}
	}
	visited := 0
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		visited++
		for _, nxt := range adj[cur] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				q = append(q, nxt)
			}
		}
	}
	if visited != len(dag.Nodes) {
		return dag, fmt.Errorf("cycle detected in workflow %s", dag.Name)
	}
	return dag, nil
}

func (d WorkflowDAG) AllowedToolsForStage(stageID string) []string {
	for _, n := range d.Nodes {
		if n.ID == stageID {
			return n.AllowedTools
		}
	}
	return nil
}

func (d WorkflowDAG) TopologicalOrder() []DagNode {
	nodeMap := make(map[string]DagNode, len(d.Nodes))
	inDeg := make(map[string]int, len(d.Nodes))
	adj := make(map[string][]string, len(d.Nodes))
	for _, n := range d.Nodes {
		nodeMap[n.ID] = n
		inDeg[n.ID] = 0
	}
	for _, e := range d.Edges {
		adj[e[0]] = append(adj[e[0]], e[1])
		inDeg[e[1]]++
	}
	var q []string
	for _, n := range d.Nodes {
		if inDeg[n.ID] == 0 {
			q = append(q, n.ID)
		}
	}
	var out []DagNode
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		out = append(out, nodeMap[cur])
		for _, nxt := range adj[cur] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				q = append(q, nxt)
			}
		}
	}
	return out
}
