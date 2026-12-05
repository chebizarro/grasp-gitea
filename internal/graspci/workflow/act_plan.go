package workflow

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrUnsupportedAct marks syntax for which a split invocation does not have
// equivalent execution or evidence. Do not pass the original YAML to act.
var ErrUnsupportedAct = errors.New("unsupported act workflow")

const maxActUnits = 128

var actID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
var actSelector = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var actSecretExpr = regexp.MustCompile(`^secrets\.([A-Z_][A-Z0-9_]{0,63})$`)
var actMatrixExpr = regexp.MustCompile(`^matrix\.([A-Za-z_][A-Za-z0-9_-]{0,63})$`)

// ActPlan contains an execution order and the exact invocation template for
// each job. Declared job IDs survive matrix expansion.
type ActPlan struct {
	Name     string
	Triggers Triggers
	Jobs     []ActJob
}

type ActJob struct {
	ID              string
	Needs           []string
	Condition       string
	TolerateFailure bool
	FailFast        bool
	Cells           []ActCell
}

type ActCell struct {
	Label  string
	Matrix map[string]string
	steps  []*yaml.Node
}

func unsupportedAct(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsupportedAct, fmt.Sprintf(format, args...))
}

func ParseAct(raw []byte) (*ActPlan, error) {
	if len(raw) == 0 || len(raw) > MaxFileBytes {
		return nil, unsupportedAct("manifest size out of bounds")
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	var node yaml.Node
	if err := d.Decode(&node); err != nil || d.Decode(new(yaml.Node)) != io.EOF {
		return nil, unsupportedAct("expected one valid YAML document")
	}
	expanded, err := expand(&node, 0, new(int), new(int))
	if err != nil {
		return nil, unsupportedAct("%s", err)
	}
	if len(expanded.Content) != 1 {
		return nil, unsupportedAct("expected a workflow mapping")
	}
	fields, err := actFields(expanded.Content[0], "name", "on", "jobs")
	if err != nil {
		return nil, err
	}
	p := new(ActPlan)
	if n := fields["name"]; n != nil {
		if n.Tag != "!!str" || strings.Contains(n.Value, "${{") {
			return nil, unsupportedAct("workflow name must be literal")
		}
		p.Name = n.Value
	}
	if n := fields["on"]; n == nil {
		return nil, unsupportedAct("missing trigger declaration")
	} else if err := n.Decode(&p.Triggers); err != nil || len(p.Triggers) == 0 {
		return nil, unsupportedAct("invalid or unsupported trigger declaration")
	}
	jobs := fields["jobs"]
	if jobs == nil || jobs.Kind != yaml.MappingNode || len(jobs.Content) == 0 || len(jobs.Content)/2 > maxActUnits {
		return nil, unsupportedAct("invalid job count or mapping")
	}
	byID := map[string]ActJob{}
	ordered := make([]string, 0, len(jobs.Content)/2)
	units := 0
	for i := 0; i < len(jobs.Content); i += 2 {
		id := jobs.Content[i].Value
		if !actID.MatchString(id) {
			return nil, unsupportedAct("invalid declared job ID")
		}
		j, err := parseActJob(id, jobs.Content[i+1])
		if err != nil {
			return nil, fmt.Errorf("job %s: %w", id, err)
		}
		units += len(j.Cells)
		if units > maxActUnits {
			return nil, unsupportedAct("too many expanded units")
		}
		byID[id] = j
		ordered = append(ordered, id)
	}
	// Keep stable manifest order among independent jobs, then advance each
	// indexed dependent exactly once per completed prerequisite.
	blocked := make(map[string]int, len(byID))
	dependents := make(map[string][]string, len(byID))
	var ready []string
	for _, id := range ordered {
		j := byID[id]
		blocked[id] = len(j.Needs)
		if len(j.Needs) == 0 {
			ready = append(ready, id)
		}
		for _, need := range j.Needs {
			if _, ok := byID[need]; !ok {
				return nil, unsupportedAct("job %s depends on missing job %s", id, need)
			}
			dependents[need] = append(dependents[need], id)
		}
	}
	for i := 0; i < len(ready); i++ {
		id := ready[i]
		p.Jobs = append(p.Jobs, byID[id])
		for _, next := range dependents[id] {
			blocked[next]--
			if blocked[next] == 0 {
				ready = append(ready, next)
			}
		}
	}
	if len(p.Jobs) != len(byID) {
		return nil, unsupportedAct("job dependency cycle")
	}
	return p, nil
}

func actFields(n *yaml.Node, allowed ...string) (map[string]*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, unsupportedAct("expected a YAML mapping")
	}
	m := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if !slices.Contains(allowed, k) {
			return nil, unsupportedAct("field %q", k)
		}
		m[k] = n.Content[i+1]
	}
	return m, nil
}

func parseActJob(id string, n *yaml.Node) (ActJob, error) {
	f, err := actFields(n, "runs-on", "needs", "if", "continue-on-error", "strategy", "steps")
	if err != nil {
		return ActJob{}, err
	}
	j := ActJob{ID: id, Condition: "success()", FailFast: true}
	if needs := f["needs"]; needs != nil {
		if needs.Kind == yaml.SequenceNode {
			for _, v := range needs.Content {
				if v.Tag != "!!str" {
					return j, unsupportedAct("needs must contain job identifiers")
				}
				j.Needs = append(j.Needs, v.Value)
			}
		} else if needs.Tag == "!!str" {
			j.Needs = []string{needs.Value}
		} else {
			return j, unsupportedAct("needs must be a job identifier or list")
		}
		seen := map[string]bool{}
		for _, need := range j.Needs {
			if !actID.MatchString(need) || seen[need] {
				return j, unsupportedAct("invalid or duplicate needs identifier")
			}
			seen[need] = true
		}
	}
	if cond := f["if"]; cond != nil {
		v := strings.TrimSpace(cond.Value)
		if inner, ok := actExpression(v); ok {
			v = inner
		}
		switch v {
		case "true": // implicit success() gate
		case "false", "success()", "failure()", "always()":
			j.Condition = v
		default:
			return j, unsupportedAct("job if expression")
		}
	}
	if coe := f["continue-on-error"]; coe != nil {
		if coe.Tag != "!!bool" {
			return j, unsupportedAct("dynamic continue-on-error")
		}
		if err := coe.Decode(&j.TolerateFailure); err != nil {
			return j, err
		}
	}
	cells := []map[string]string{nil}
	if strategy := f["strategy"]; strategy != nil {
		fields, err := actFields(strategy, "matrix", "fail-fast")
		if err != nil {
			return j, err
		}
		if ff := fields["fail-fast"]; ff != nil {
			if ff.Tag != "!!bool" {
				return j, unsupportedAct("dynamic fail-fast")
			}
			if err := ff.Decode(&j.FailFast); err != nil {
				return j, err
			}
		}
		if matrix := fields["matrix"]; matrix != nil {
			cells, err = expandActMatrix(matrix)
			if err != nil {
				return j, err
			}
		}
	}
	label := f["runs-on"]
	if label == nil || label.Tag != "!!str" {
		return j, unsupportedAct("runs-on must select one label")
	}
	steps := f["steps"]
	if steps == nil || steps.Kind != yaml.SequenceNode || len(steps.Content) == 0 || len(steps.Content) > 128 {
		return j, unsupportedAct("invalid step list")
	}
	for _, cell := range cells {
		resolved := label.Value
		if expr, ok := actExpression(resolved); ok {
			axis := actMatrixExpr.FindStringSubmatch(expr)
			if len(axis) == 0 {
				return j, unsupportedAct("dynamic runs-on expression")
			}
			resolved = cell[axis[1]]
		}
		if !actSelector.MatchString(resolved) {
			return j, unsupportedAct("invalid runs-on label")
		}
		for _, step := range steps.Content {
			if err := validateActStep(step, cell); err != nil {
				return j, err
			}
		}
		j.Cells = append(j.Cells, ActCell{Label: resolved, Matrix: cell, steps: steps.Content})
	}
	return j, nil
}

func actExpression(s string) (string, bool) {
	s, prefix := strings.CutPrefix(strings.TrimSpace(s), "${{")
	s, suffix := strings.CutSuffix(s, "}}")
	return strings.TrimSpace(s), prefix && suffix
}

func expandActMatrix(n *yaml.Node) ([]map[string]string, error) {
	if n.Kind != yaml.MappingNode || len(n.Content) == 0 {
		return nil, unsupportedAct("matrix must be a static mapping")
	}
	cells := []map[string]string{{}}
	for i := 0; i < len(n.Content); i += 2 {
		axis, values := n.Content[i].Value, n.Content[i+1]
		if !actID.MatchString(axis) || axis == "include" || axis == "exclude" || values.Kind != yaml.SequenceNode || len(values.Content) == 0 || len(cells)*len(values.Content) > maxActUnits {
			return nil, unsupportedAct("matrix axis, include/exclude, or size")
		}
		var next []map[string]string
		seen := map[string]bool{}
		for _, v := range values.Content {
			if v.Tag != "!!str" || strings.Contains(v.Value, "${{") || seen[v.Value] {
				return nil, unsupportedAct("matrix values must be distinct literal strings")
			}
			seen[v.Value] = true
			for _, cell := range cells {
				c := maps.Clone(cell)
				c[axis] = v.Value
				next = append(next, c)
			}
		}
		cells = next
	}
	return cells, nil
}

func validateActStep(n *yaml.Node, matrix map[string]string) error {
	// No actions, reusable workflows, services, outputs, credentials, or
	// external artifact servers are part of this lane's evidence contract.
	f, err := actFields(n, "run", "name", "id", "shell", "env")
	if err != nil {
		return err
	}
	if run := f["run"]; run == nil || run.Tag != "!!str" || strings.TrimSpace(run.Value) == "" {
		return unsupportedAct("expected a run step")
	}
	if shell := f["shell"]; shell != nil && (shell.Tag != "!!str" || !slices.Contains([]string{"bash", "sh"}, shell.Value)) {
		return unsupportedAct("nonstandard step shell")
	}
	if id := f["id"]; id != nil && (id.Tag != "!!str" || !actID.MatchString(id.Value)) {
		return unsupportedAct("invalid step ID")
	}
	if name := f["name"]; name != nil && name.Tag != "!!str" {
		return unsupportedAct("invalid step name")
	}
	if e := f["env"]; e != nil {
		if e.Kind != yaml.MappingNode {
			return unsupportedAct("invalid step environment")
		}
		for i := 0; i < len(e.Content); i += 2 {
			if e.Content[i+1].Tag != "!!str" {
				return unsupportedAct("step environment values must be strings")
			}
		}
	}
	secretValue := map[*yaml.Node]bool{}
	if e := f["env"]; e != nil {
		for i := 1; i < len(e.Content); i += 2 {
			expr, ok := actExpression(e.Content[i].Value)
			if ok && actSecretExpr.MatchString(expr) {
				secretValue[e.Content[i]] = true
			}
		}
	}
	for _, field := range n.Content {
		stack := []*yaml.Node{field}
		for len(stack) > 0 {
			x := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stack = append(stack, x.Content...)
			if secretValue[x] {
				continue
			}
			rest := x.Value
			for {
				_, after, found := strings.Cut(rest, "${{")
				if !found {
					break
				}
				expr, tail, closed := strings.Cut(after, "}}")
				axis := actMatrixExpr.FindStringSubmatch(strings.TrimSpace(expr))
				if !closed || len(axis) == 0 {
					return unsupportedAct("step expression outside a literal matrix axis")
				}
				if _, ok := matrix[axis[1]]; !ok {
					return unsupportedAct("step expression references missing matrix axis")
				}
				rest = tail
			}
		}
	}
	return nil
}

// SecretNames returns only exact step-environment secret references. No
// secret interpolation in shell source or computed names is supported.
func (c ActCell) SecretNames() []string {
	names := map[string]bool{}
	for _, step := range c.steps {
		for i := 0; i < len(step.Content); i += 2 {
			if step.Content[i].Value != "env" {
				continue
			}
			for j := 1; j < len(step.Content[i+1].Content); j += 2 {
				expr, ok := actExpression(step.Content[i+1].Content[j].Value)
				if !ok {
					continue
				}
				m := actSecretExpr.FindStringSubmatch(expr)
				if len(m) > 0 {
					names[m[1]] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// Manifest gives act one job and at most one matrix cell, preserving the job
// identifier and matrix context while omitting outer policy handled by W11.
func (c ActCell) Manifest(id, event string) ([]byte, error) {
	j := map[string]any{"runs-on": c.Label, "steps": c.steps}
	if len(c.Matrix) != 0 {
		singleton := make(map[string][]string, len(c.Matrix))
		for k, v := range c.Matrix {
			singleton[k] = []string{v}
		}
		j["strategy"] = map[string]any{"matrix": singleton}
	}
	return yaml.Marshal(map[string]any{"on": event, "jobs": map[string]any{id: j}})
}
