// Package workflow validates the version 1 native Nix workflow grammar. It
// never evaluates Nix or reads files from a worktree.
package workflow

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const MaxFileBytes = 256 << 10
const maxJobs = 256

var safeName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
var secretName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func validName(s string) bool { return len(s) <= 128 && safeName.MatchString(s) }

type Workflow struct {
	Version        int                     `yaml:"version"`
	Name           string                  `yaml:"name"`
	System         string                  `yaml:"system"`
	On             Triggers                `yaml:"on"`
	Jobs           map[string]*Job         `yaml:"jobs"`
	Requirements   Requirements            `yaml:"requirements"`
	Environment    string                  `yaml:"environment"`
	Reuse          string                  `yaml:"reuse"`
	NeedsWorkflows map[string]WorkflowNeed `yaml:"needs-workflows"`
	Concurrency    struct {
		CancelSupersededPRRuns *bool `yaml:"cancel-superseded-pr-runs"`
	} `yaml:"concurrency"`
}

type Job struct {
	System          string              `yaml:"system"`
	Build           string              `yaml:"build"`
	Run             string              `yaml:"run"`
	Steps           Steps               `yaml:"steps"`
	Needs           []string            `yaml:"needs"`
	If              *Condition          `yaml:"if"`
	Inputs          *Inputs             `yaml:"inputs"`
	ContinueOnError bool                `yaml:"continue-on-error"`
	Artifacts       map[string]Artifact `yaml:"artifacts"`
	PublicOutputs   map[string]string   `yaml:"public-outputs"`
	Secrets         []string            `yaml:"secrets"`
	Requirements    Requirements        `yaml:"requirements"`
	Environment     string              `yaml:"environment"`
	Concurrency     *struct {
		Group            string `yaml:"group"`
		CancelInProgress bool   `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Cancellation struct {
		Grace Seconds `yaml:"grace"`
	} `yaml:"cancellation"`
	Timeout Seconds `yaml:"timeout"`
}

type WorkflowNeed struct {
	File string `yaml:"file"`
	Wait string `yaml:"wait"`
}

func (w *WorkflowNeed) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!str" {
		w.File = n.Value
		return nil
	}
	type plain WorkflowNeed
	return strictNode(n, (*plain)(w))
}

type Artifact struct {
	Path    string `yaml:"path"`
	Storage string `yaml:"storage"`
	Package string `yaml:"package"`
}

func (a *Artifact) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!str" {
		a.Path = n.Value
		return nil
	}
	type plain Artifact
	return strictNode(n, (*plain)(a))
}

type Inputs struct {
	Names     []string
	Selection map[string]InputSelection
}
type InputSelection struct {
	AllowFailure bool              `yaml:"allow-failure"`
	Artifacts    map[string]string `yaml:"artifacts"`
	Outputs      map[string]string `yaml:"outputs"`
}

func (i *Inputs) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.SequenceNode:
		return n.Decode(&i.Names)
	case yaml.MappingNode:
		if err := strictNode(n, &i.Selection); err != nil {
			return err
		}
		i.Names = slices.Sorted(maps.Keys(i.Selection))
		return nil
	}
	return fmt.Errorf("inputs must be a list or mapping")
}

type Seconds uint64

func (s *Seconds) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag != "!!int" && n.Tag != "!!str" {
		return fmt.Errorf("invalid duration")
	}
	v := strings.TrimSpace(n.Value)
	multiplier := uint64(1)
	if len(v) > 0 {
		switch v[len(v)-1] {
		case 'h':
			multiplier = 3600
		case 'm':
			multiplier = 60
		case 's':
		default:
			multiplier = 0
		}
		if multiplier != 0 {
			v = v[:len(v)-1]
		} else {
			multiplier = 1
		}
	}
	x, err := strconv.ParseUint(v, 10, 64)
	if err != nil || x == 0 || x > ^uint64(0)/multiplier {
		return fmt.Errorf("invalid duration %q", n.Value)
	}
	*s = Seconds(x * multiplier)
	return nil
}

// Decode through KnownFields even inside types with custom YAML syntax. yaml.Node.Decode
// by itself does not propagate KnownFields from the parent decoder.
func strictNode(n *yaml.Node, dst any) error {
	raw, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	return d.Decode(dst)
}

// Expand aliases before type checking so a reference cannot bypass the schema.
func expand(n *yaml.Node, depth int, count, budget *int) (*yaml.Node, error) {
	(*count)++
	*budget += len(n.Value) + len(n.HeadComment) + len(n.LineComment) + len(n.FootComment)
	if depth > 40 || *count > 32000 || *budget > 4*MaxFileBytes {
		return nil, fmt.Errorf("workflow YAML exceeds complexity limit")
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return nil, fmt.Errorf("unresolved YAML alias")
		}
		return expand(n.Alias, depth+1, count, budget)
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return nil, fmt.Errorf("explicit YAML tags are not supported")
	}
	copy := *n
	copy.Anchor = ""
	copy.Content = make([]*yaml.Node, 0, len(n.Content))
	for _, child := range n.Content {
		c, err := expand(child, depth+1, count, budget)
		if err != nil {
			return nil, err
		}
		copy.Content = append(copy.Content, c)
	}
	n = &copy
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Tag != "!!str" || seen[k.Value] {
				return nil, fmt.Errorf("invalid or duplicate YAML key at line %d", k.Line)
			}
			seen[k.Value] = true
		}
	}
	return n, nil
}

func Parse(raw []byte) (*Workflow, error) {
	if len(raw) == 0 || len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("workflow size out of bounds")
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	var node yaml.Node
	if err := d.Decode(&node); err != nil {
		return nil, err
	}
	if err := d.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("workflow must be a single YAML document")
	}
	expanded, err := expand(&node, 0, new(int), new(int))
	if err != nil {
		return nil, err
	}
	node = *expanded
	if len(node.Content) != 1 || node.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("workflow must be a mapping")
	}
	// The YAML library coerces scalar values into string fields by default. Check
	// scalar types against the schema before decoding.
	if err := checkTypes(node.Content[0], workflowSchema); err != nil {
		return nil, err
	}
	var w Workflow
	if err := strictNode(node.Content[0], &w); err != nil {
		return nil, err
	}
	if err := w.validate(); err != nil {
		return nil, err
	}
	return &w, nil
}

func (w *Workflow) validate() error {
	if w.Version != 1 || len(w.Jobs) == 0 || len(w.Jobs) > maxJobs || len(w.On) == 0 {
		return fmt.Errorf("workflow requires version 1, on, and 1–%d jobs", maxJobs)
	}
	if w.System != "" && !validName(w.System) {
		return fmt.Errorf("invalid workflow system")
	}
	if w.Environment != "" && !sha256Hex.MatchString(w.Environment) {
		return fmt.Errorf("invalid workflow environment digest")
	}
	if w.Reuse == "" {
		w.Reuse = "commit"
	}
	if !slices.Contains([]string{"commit", "oid", "never"}, w.Reuse) {
		return fmt.Errorf("invalid workflow reuse")
	}
	if err := w.Requirements.Validate(); err != nil {
		return err
	}
	filenames := map[string]bool{}
	for alias, need := range w.NeedsWorkflows {
		if !validName(alias) || !IsFilename(need.File) || filenames[need.File] || (need.Wait != "" && need.Wait != "workflow" && need.Wait != "referenced") {
			return fmt.Errorf("invalid workflow dependency %q", alias)
		}
		filenames[need.File] = true
	}
	for id, j := range w.Jobs {
		if !validName(id) || j == nil {
			return fmt.Errorf("invalid job %q", id)
		}
		if err := j.validate(id, w); err != nil {
			return fmt.Errorf("job %q: %w", id, err)
		}
	}
	return validateGraph(map[string]*Workflow{"": w}, false)
}

func IsFilename(s string) bool {
	base, ok := strings.CutSuffix(s, ".yaml")
	if !ok {
		base, ok = strings.CutSuffix(s, ".yml")
	}
	return ok && validName(base)
}

func (j *Job) validate(id string, w *Workflow) error {
	if j.System == "" {
		j.System = w.System
	}
	if j.System != "" && !validName(j.System) {
		return fmt.Errorf("invalid system")
	}
	if j.Environment == "" {
		j.Environment = w.Environment
	}
	if j.Environment != "" && !sha256Hex.MatchString(j.Environment) {
		return fmt.Errorf("invalid environment digest")
	}
	if err := j.Requirements.Validate(); err != nil {
		return err
	}
	j.Requirements = w.Requirements.Overlay(j.Requirements)
	if err := ValidateSecretNames(j.Secrets); err != nil {
		return err
	}
	switch {
	case j.Build != "":
		if j.Run != "" || j.Steps != nil || len(j.Needs) != 0 || len(j.Secrets) != 0 || j.Cancellation.Grace != 0 || j.Concurrency != nil {
			return fmt.Errorf("invalid pure build options")
		}
		system, err := buildSystem(j.Build)
		if err != nil {
			return err
		}
		j.System = system
	case j.Steps != nil:
		if j.Run != "" {
			return fmt.Errorf("steps and run are mutually exclusive")
		}
		if err := j.Steps.validate(j.System, j.Secrets); err != nil {
			return err
		}
	default:
		if j.Run == "" {
			j.Run = id
		}
		if !validName(j.System) || !validCommand(j.Run) {
			return fmt.Errorf("invalid run command or missing system")
		}
	}
	if j.Concurrency != nil && !validName(j.Concurrency.Group) {
		return fmt.Errorf("invalid concurrency group")
	}
	packages := map[string]string{}
	if err := validateArtifacts(j.Artifacts, packages); err != nil {
		return err
	}
	for name, path := range j.PublicOutputs {
		if !validName(name) || !relative(path) {
			return fmt.Errorf("invalid public output %q", name)
		}
	}
	if j.If != nil {
		if j.Inputs == nil {
			return fmt.Errorf("conditional jobs require explicit inputs")
		}
		if err := j.If.validate(j.Needs, false); err != nil {
			return err
		}
	}
	needs := map[string]bool{}
	for _, ref := range j.Needs {
		if needs[ref] {
			return fmt.Errorf("duplicate dependency %q", ref)
		}
		needs[ref] = true
	}
	if j.Inputs != nil {
		seen := map[string]bool{}
		for _, ref := range j.Inputs.Names {
			if !needs[ref] || seen[ref] {
				return fmt.Errorf("invalid input %q", ref)
			}
			seen[ref] = true
			sel := j.Inputs.Selection[ref]
			if len(sel.Artifacts)+len(sel.Outputs) > 128 || (strings.Contains(ref, "#") && (sel.AllowFailure || len(sel.Outputs) > 0)) {
				return fmt.Errorf("invalid input selection for %q", ref)
			}
			for _, m := range []map[string]string{sel.Artifacts, sel.Outputs} {
				for k, v := range m {
					if !validName(k) || (v != "required" && v != "optional") {
						return fmt.Errorf("invalid input declaration %q", k)
					}
				}
			}
		}
	}
	return nil
}

func buildSystem(s string) (string, error) {
	p := strings.Split(s, ".")
	if len(p) != 3 || (p[0] != "packages" && p[0] != "checks") || !validName(p[1]) || !validName(p[2]) {
		return "", fmt.Errorf("invalid build selector %q", s)
	}
	return p[1], nil
}
func validCommand(s string) bool {
	p := strings.Split(s, ".")
	if len(p) > 3 || (len(p) > 1 && slices.Contains([]string{"apps", "packages", "checks", "ngit-ci"}, p[0])) {
		return false
	}
	for _, part := range p {
		if !validName(part) {
			return false
		}
	}
	return true
}

// ValidateSecretNames applies the provider boundary too, so a reserved name
// fails before an allocation is prepared.
func ValidateSecretNames(names []string) error {
	if len(names) > 100 {
		return fmt.Errorf("too many secret declarations")
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !secretName.MatchString(name) || len(name) > 64 || seen[name] || slices.Contains([]string{"PATH", "HOME", "CI", "DOCKER_HOST", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"}, name) || strings.HasPrefix(name, "NGIT_CI_") || strings.HasPrefix(name, "RUNNER_") || strings.HasPrefix(name, "ACTIONS_") {
			return fmt.Errorf("invalid or duplicate secret declaration")
		}
		seen[name] = true
	}
	return nil
}
func relative(s string) bool {
	if strings.ContainsAny(s, "\\\x00\r\n") {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}
func validateArtifacts(artifacts map[string]Artifact, packages map[string]string) error {
	for name, a := range artifacts {
		if !validName(name) || !relative(a.Path) || (a.Storage != "" && a.Storage != "individual" && a.Storage != "archive") || (a.Package != "" && !validName(a.Package)) {
			return fmt.Errorf("invalid artifact %q", name)
		}
		if a.Package != "" {
			storage := a.Storage
			if storage == "" {
				storage = "archive"
			}
			if old := packages[a.Package]; old != "" && old != storage {
				return fmt.Errorf("conflicting artifact package storage")
			}
			packages[a.Package] = storage
		}
	}
	return nil
}
