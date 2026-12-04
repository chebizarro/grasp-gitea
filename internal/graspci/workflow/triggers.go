package workflow

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	Push        = "push"
	PullRequest = "pull_request"
	Issues      = "issues"
	Release     = "release"
	Manual      = "manual"
)

type Trigger struct {
	Kind, Ref, Activity, Application, Channel string
	// nil means the diff was unavailable; a non-nil empty slice is an empty diff.
	ChangedFiles []string
}
type Triggers map[string]map[string][]string

func (t *Triggers) UnmarshalYAML(n *yaml.Node) error {
	result := Triggers{}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			name, settings := n.Content[i].Value, n.Content[i+1]
			filters := map[string][]string{}
			if settings.Kind == yaml.MappingNode {
				for j := 0; j < len(settings.Content); j += 2 {
					field, v := settings.Content[j].Value, settings.Content[j+1]
					var entries []string
					if v.Tag == "!!str" && !slices.Contains([]string{"paths", "paths-ignore", "applications", "channels"}, field) && !(name == Release && field == "types") {
						entries = []string{v.Value}
					} else if err := v.Decode(&entries); err != nil {
						return err
					}
					filters[field] = entries
				}
			} else if settings.Tag != "!!null" {
				return expect(settings, "trigger mapping or null")
			}
			result[name] = filters
		}
	} else {
		names := []string{n.Value}
		if n.Kind == yaml.SequenceNode {
			if err := n.Decode(&names); err != nil {
				return err
			}
		}
		for _, name := range names {
			if _, ok := result[name]; ok {
				return fmt.Errorf("duplicate trigger %q", name)
			}
			result[name] = nil
		}
	}
	for kind, filters := range result {
		var allowed []string
		switch kind {
		case Push:
			allowed = []string{"branches", "branches-ignore", "tags", "tags-ignore", "paths", "paths-ignore"}
		case PullRequest:
			allowed = []string{"types", "branches", "branches-ignore", "paths", "paths-ignore"}
		case Issues:
			allowed = []string{"types"}
		case Release:
			allowed = []string{"types", "applications", "channels"}
		case Manual, "workflow_dispatch":
		default:
			return fmt.Errorf("unknown trigger %q", kind)
		}
		for key, values := range filters {
			if !slices.Contains(allowed, key) {
				return fmt.Errorf("unknown %s filter %q", kind, key)
			}
			if _, ok := filters[key+"-ignore"]; ok {
				return fmt.Errorf("cannot combine %s with %s-ignore", key, key)
			}
			if key != "types" && key != "channels" && key != "applications" {
				for _, v := range values {
					if key == "paths" {
						v = strings.TrimPrefix(v, "!")
					}
					if _, err := compileGlob(v); err != nil {
						return err
					}
				}
			}
		}
	}
	*t = result
	return nil
}

func (tr Triggers) Matches(t Trigger) bool {
	f, ok := tr[t.Kind]
	if t.Kind == Manual && !ok {
		_, ok = tr["workflow_dispatch"]
	}
	if !ok {
		return false
	}
	switch t.Kind {
	case PullRequest:
		if names, ok := f["types"]; ok {
			if !slices.Contains(names, t.Activity) {
				return false
			}
		} else if !slices.Contains([]string{"opened", "synchronize", "reopened"}, t.Activity) {
			return false
		}
		if !refMatch(f, "branches", strings.TrimPrefix(t.Ref, "refs/heads/")) {
			return false
		}
		return pathMatch(f, t.ChangedFiles)
	case Push:
		branches := specified(f, "branches")
		tags := specified(f, "tags")
		if branch, ok := strings.CutPrefix(t.Ref, "refs/heads/"); ok {
			return (branches || !tags) && refMatch(f, "branches", branch) && pathMatch(f, t.ChangedFiles)
		}
		if tag, ok := strings.CutPrefix(t.Ref, "refs/tags/"); ok {
			return (tags || !branches) && refMatch(f, "tags", tag)
		}
		return false
	case Issues:
		return listed(f, "types", t.Activity)
	case Release:
		return listed(f, "types", "published") && listed(f, "applications", t.Application) && listed(f, "channels", t.Channel)
	case Manual:
		return true
	default:
		return false
	}
}

func listed(f map[string][]string, key, value string) bool {
	l, ok := f[key]
	return !ok || slices.Contains(l, value)
}
func specified(f map[string][]string, key string) bool {
	_, i := f[key]
	_, e := f[key+"-ignore"]
	return i || e
}
func refMatch(f map[string][]string, key, value string) bool {
	if specified(f, key) && value == "" {
		return false
	}
	if l, ok := f[key]; ok {
		return anyGlob(l, value)
	}
	return !anyGlob(f[key+"-ignore"], value)
}
func pathMatch(f map[string][]string, files []string) bool {
	if files == nil {
		return true
	}
	if l, ok := f["paths"]; ok {
		var includes, excludes []string
		for _, p := range l {
			if neg, ok := strings.CutPrefix(p, "!"); ok {
				excludes = append(excludes, neg)
			} else {
				includes = append(includes, p)
			}
		}
		return slices.ContainsFunc(files, func(file string) bool { return anyGlob(includes, file) && !anyGlob(excludes, file) })
	}
	if ignored, ok := f["paths-ignore"]; ok {
		return slices.ContainsFunc(files, func(file string) bool { return !anyGlob(ignored, file) })
	}
	return true
}
func anyGlob(patterns []string, value string) bool {
	for _, p := range patterns {
		if re, err := compileGlob(p); err == nil && re.MatchString(value) {
			return true
		}
	}
	return false
}

// GitHub-style * doesn't cross a slash; ** can span directories, including zero.
func compileGlob(p string) (*regexp.Regexp, error) {
	if len(p) == 0 || len(p) > 512 {
		return nil, fmt.Errorf("invalid glob length")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				i++
				if i+1 < len(p) && p[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(p[i+1:], ']')
			if end < 0 {
				return nil, fmt.Errorf("unclosed glob class")
			}
			end += i + 1
			klass := p[i+1 : end]
			if strings.HasPrefix(klass, "!") {
				klass = "^" + klass[1:]
			}
			b.WriteString("[" + klass + "]")
			i = end
		case '{':
			b.WriteString("(?:")
		case '}':
			b.WriteByte(')')
		case ',':
			b.WriteByte('|')
		case '\\':
			i++
			if i >= len(p) {
				return nil, fmt.Errorf("dangling glob escape")
			}
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
