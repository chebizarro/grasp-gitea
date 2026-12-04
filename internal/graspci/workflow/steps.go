package workflow

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type Steps []Step
type Step struct {
	ID              string              `yaml:"-"`
	Run             string              `yaml:"run"`
	Build           string              `yaml:"build"`
	Cleanup         string              `yaml:"cleanup"`
	Secrets         []string            `yaml:"secrets"`
	Cache           string              `yaml:"cache"`
	Artifacts       map[string]Artifact `yaml:"artifacts"`
	If              *Condition          `yaml:"if"`
	ContinueOnError *bool               `yaml:"continue-on-error"`
}

func (s *Steps) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 || len(n.Content) > 32 {
		return expect(n, "1–32 ordered steps")
	}
	*s = make(Steps, 0, len(n.Content))
	for _, v := range n.Content {
		var step Step
		switch {
		case v.Tag == "!!str":
			step.ID = v.Value
		case v.Kind == yaml.MappingNode && len(v.Content) == 2:
			step.ID = v.Content[0].Value
			if err := strictNode(v.Content[1], &step); err != nil {
				return err
			}
		default:
			return expect(v, "a command name or one named step")
		}
		*s = append(*s, step)
	}
	return nil
}

func (s Steps) validate(system string, secrets []string) error {
	if !validName(system) {
		return fmt.Errorf("steps require a system")
	}
	seen := map[string]bool{}
	var previous []string
	for i := range s {
		step := &s[i]
		if !validName(step.ID) || len(step.ID) > 64 || strings.HasPrefix(step.ID, "nix-") || strings.HasPrefix(step.ID, "cleanup-") || seen[step.ID] {
			return fmt.Errorf("invalid or duplicate step %q", step.ID)
		}
		seen[step.ID] = true
		if step.Build != "" {
			sys, err := buildSystem(step.Build)
			if err != nil || sys != system || len(previous) != 0 || step.Run != "" || step.Cleanup != "" || step.If != nil || step.ContinueOnError != nil || len(step.Artifacts) != 0 {
				return fmt.Errorf("invalid build step %q", step.ID)
			}
			if err := ValidateSecretNames(step.Secrets); err != nil {
				return err
			}
			for _, key := range step.Secrets {
				if !slices.Contains(secrets, key) {
					return fmt.Errorf("build step has undeclared secret")
				}
			}
			if step.Cache != "" && step.Cache != "shared" && step.Cache != "none" {
				return fmt.Errorf("invalid build step cache policy")
			}
			if len(step.Secrets) > 0 && step.Cache == "" {
				step.Cache = "none"
			}
		} else {
			if step.Run == "" {
				step.Run = step.ID
			}
			if !validCommand(step.Run) || (step.Cleanup != "" && !validCommand(step.Cleanup)) || len(step.Secrets) != 0 || step.Cache != "" {
				return fmt.Errorf("invalid run step %q", step.ID)
			}
			if err := validateArtifacts(step.Artifacts, map[string]string{}); err != nil {
				return err
			}
			if step.If != nil {
				if err := step.If.validate(previous, true); err != nil {
					return err
				}
			}
			previous = append(previous, step.ID)
		}
	}
	return nil
}

func CommandAttribute(system, name string) string { return "ngit-ci.commands." + system + "." + name }

type Condition struct {
	All    []Condition `yaml:"all"`
	Any    []Condition `yaml:"any"`
	Result string      `yaml:"result"`
	In     []string    `yaml:"in"`
	Output *struct {
		Job  string `yaml:"job"`
		Name string `yaml:"name"`
	} `yaml:"output"`
	Equals *string `yaml:"equals"`
	Exists *bool   `yaml:"exists"`
}

type Evidence struct {
	Outcome string
	// nil means no authoritative output evidence; an empty map is authoritative.
	Outputs map[string]string
}

func (c Condition) validate(needs []string, runtime bool) error {
	return c.validateNode(needs, runtime, 0, new(int))
}

func (c Condition) validateNode(needs []string, runtime bool, depth int, count *int) error {
	*count++
	if depth >= 16 || *count > 128 {
		return fmt.Errorf("condition exceeds complexity limit")
	}
	group := c.All
	if c.Any != nil {
		group = c.Any
	}
	output := c.Output != nil
	compare := c.Equals != nil || c.Exists != nil
	result := c.Result != "" || c.In != nil
	switch {
	case group != nil && !(c.All != nil && c.Any != nil) && !output && !compare && !result:
		if len(group) == 0 {
			return fmt.Errorf("condition group must not be empty")
		}
		for _, child := range group {
			if err := child.validateNode(needs, runtime, depth+1, count); err != nil {
				return err
			}
		}
	case group == nil && output && ((c.Equals != nil) != (c.Exists != nil)) && !result && !runtime:
		if !slices.Contains(needs, c.Output.Job) || strings.Contains(c.Output.Job, "#") || !validName(c.Output.Name) || (c.Equals != nil && len(*c.Equals) > 8192) {
			return fmt.Errorf("invalid output condition")
		}
	case group == nil && !output && !compare && slices.Contains(needs, c.Result) && len(c.In) > 0:
		seen := map[string]bool{}
		for _, v := range c.In {
			if seen[v] || !slices.Contains([]string{"success", "failure", "neutral", "cancelled", "skipped", "timed_out", "startup_failure", "cached", "unknown"}, v) || (!runtime && !strings.Contains(c.Result, "#") && (v == "cached" || v == "unknown")) {
				return fmt.Errorf("invalid condition outcome %q", v)
			}
			seen[v] = true
		}
	default:
		return fmt.Errorf("invalid condition")
	}
	return nil
}

func (c Condition) Match(evidence map[string]Evidence) bool {
	switch {
	case c.All != nil:
		for _, v := range c.All {
			if !v.Match(evidence) {
				return false
			}
		}
		return true
	case c.Any != nil:
		for _, v := range c.Any {
			if v.Match(evidence) {
				return true
			}
		}
		return false
	case c.Output != nil:
		ev := evidence[c.Output.Job]
		if ev.Outputs == nil {
			return false
		}
		v, ok := ev.Outputs[c.Output.Name]
		if c.Equals != nil {
			return ok && v == *c.Equals
		}
		return c.Exists != nil && ok == *c.Exists
	default:
		return slices.Contains(c.In, evidence[c.Result].Outcome)
	}
}
