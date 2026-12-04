package workflow

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

// Requirements uses per-path replacement, not a merge of individual operators.
type Requirements struct {
	Resources   map[string]Constraint `yaml:"resources" json:"resources,omitempty"`
	Environment map[string]Constraint `yaml:"environment" json:"environment,omitempty"`
}

type Constraint map[string]any

var equalityInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func (r Requirements) Overlay(override Requirements) Requirements {
	result := Requirements{Resources: map[string]Constraint{}, Environment: map[string]Constraint{}}
	maps.Copy(result.Resources, r.Resources)
	maps.Copy(result.Resources, override.Resources)
	maps.Copy(result.Environment, r.Environment)
	maps.Copy(result.Environment, override.Environment)
	return result
}

func (r Requirements) Validate() error {
	for path, c := range r.Resources {
		if !ValidResourceKey(path) {
			return fmt.Errorf("invalid resource path %q", path)
		}
		if err := c.validate(); err != nil {
			return fmt.Errorf("resource %q: %w", path, err)
		}
	}
	for path, c := range r.Environment {
		if !validPointer(path) {
			return fmt.Errorf("invalid environment pointer %q", path)
		}
		if err := c.validate(); err != nil {
			return fmt.Errorf("environment %q: %w", path, err)
		}
	}
	return nil
}

func ValidResourceKey(s string) bool {
	return s != "" && len(s) <= 512 && !strings.HasPrefix(s, "env/") && !strings.ContainsRune(s, 0)
}

func validPointer(s string) bool {
	if !strings.HasPrefix(s, "/") || len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '~' && (i+1 >= len(s) || (s[i+1] != '0' && s[i+1] != '1')) {
			return false
		}
	}
	return true
}

func integer(v any) (int64, bool) {
	const max = 1<<53 - 1
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int64:
		n = x
	case uint64:
		if x > max {
			return 0, false
		}
		n = int64(x)
	case json.Number:
		if !equalityInteger.MatchString(string(x)) {
			return 0, false
		}
		var err error
		n, err = x.Int64()
		if err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return n, n >= -max && n <= max
}

func ScalarValue(v any) bool {
	switch x := v.(type) {
	case string:
		return len(x) <= 8192
	case bool:
		return true
	default:
		_, ok := integer(v)
		return ok
	}
}
func (c Constraint) validate() error {
	if len(c) == 0 {
		return fmt.Errorf("empty constraint")
	}
	for op, v := range c {
		switch op {
		case "eq", "contains":
			if ScalarValue(v) {
				continue
			}
		case "gte", "lte":
			if _, ok := integer(v); ok {
				continue
			}
		}
		return fmt.Errorf("invalid operand or operator %q", op)
	}
	return nil
}

func scalarEqual(a, b any) bool {
	if n, ok := integer(a); ok {
		m, ok := integer(b)
		return ok && n == m
	}
	return ScalarValue(a) && ScalarValue(b) && reflect.DeepEqual(a, b)
}

func (c Constraint) matches(v any) bool {
	for op, operand := range c {
		switch op {
		case "eq":
			if !scalarEqual(v, operand) {
				return false
			}
		case "contains":
			list, ok := v.([]any)
			if !ok {
				return false
			}
			found := false
			for _, item := range list {
				if scalarEqual(item, operand) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		case "gte", "lte":
			n, ok := integer(v)
			m, valid := integer(operand)
			if !ok || !valid || (op == "gte" && n < m) || (op == "lte" && n > m) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func pointer(v any, path string) (any, bool) {
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	for _, key := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		key = unescape.Replace(key)
		switch at := v.(type) {
		case map[string]any:
			var ok bool
			v, ok = at[key]
			if !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(at) || strconv.Itoa(i) != key {
				return nil, false
			}
			v = at[i]
		default:
			return nil, false
		}
	}
	return v, true
}

func (r Requirements) Matches(resources map[string]any, environment any) bool {
	if r.Validate() != nil {
		return false
	}
	for path, c := range r.Resources {
		v, ok := resources[path]
		if !ok || !c.matches(v) {
			return false
		}
	}
	for path, c := range r.Environment {
		v, ok := pointer(environment, path)
		if !ok || !c.matches(v) {
			return false
		}
	}
	return true
}
