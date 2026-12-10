package nixprovider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

func resourceValues(tags nostr.Tags) (map[string]any, error) {
	values := map[string]any{}
	for _, tag := range tags {
		if len(tag) == 0 || tag[0] != "f" {
			continue
		}
		if len(tag) < 2 {
			return nil, fmt.Errorf("missing resource expression")
		}
		parts := strings.SplitN(tag[1], ":", 3)
		if len(parts) != 3 || parts[1] != "eq" {
			return nil, fmt.Errorf("invalid resource expression")
		}
		path, err := decodePath(parts[0])
		if err != nil || !workflow.ValidResourceKey(path) {
			return nil, fmt.Errorf("invalid resource key")
		}
		if _, exists := values[path]; exists {
			return nil, fmt.Errorf("duplicate resource key %q", path)
		}
		val, err := decodeUniqueJSON([]byte(parts[2]))
		if err != nil || !resourceValue(val) {
			return nil, fmt.Errorf("invalid resource value for %q", path)
		}
		values[path] = val
	}
	return values, nil
}

func resourceValue(v any) bool {
	if workflow.ScalarValue(v) {
		return true
	}
	list, ok := v.([]any)
	if !ok {
		return false
	}
	var typ reflect.Type
	for _, item := range list {
		if !workflow.ScalarValue(item) {
			return false
		}
		kind := reflect.TypeOf(item)
		if typ != nil && kind != typ {
			return false
		}
		typ = kind
	}
	return true
}

// ManualRequirements parses the job-scoped effective override language. The
// caller supplies only tags from an already authorized manual trigger.
func ManualRequirements(tags nostr.Tags) (map[string]workflow.Requirements, error) {
	jobs := map[string]workflow.Requirements{}
	for _, tag := range tags {
		if wire.Field(tag, 0) != "f" {
			continue
		}
		parts := strings.SplitN(wire.Field(tag, 1), ":", 3)
		job := wire.Field(tag, 2)
		if len(parts) != 3 || job == "" {
			return nil, fmt.Errorf("invalid job requirement override")
		}
		path, err := decodePath(parts[0])
		if err != nil {
			return nil, err
		}
		value, err := decodeUniqueJSON([]byte(parts[2]))
		if err != nil {
			return nil, err
		}
		req := jobs[job]
		if req.Resources == nil {
			req.Resources = map[string]workflow.Constraint{}
			req.Environment = map[string]workflow.Constraint{}
		}
		target := req.Resources
		if pointer, ok := strings.CutPrefix(path, "env"); ok && strings.HasPrefix(pointer, "/") {
			target = req.Environment
			path = pointer
		}
		if target[path] == nil {
			target[path] = workflow.Constraint{}
		}
		if _, ok := target[path][parts[1]]; ok {
			return nil, fmt.Errorf("duplicate job requirement override")
		}
		target[path][parts[1]] = value
		if err := req.Validate(); err != nil {
			return nil, err
		}
		jobs[job] = req
	}
	return jobs, nil
}

func decodePath(path string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] != '%' {
			b.WriteByte(path[i])
			continue
		}
		if i+2 >= len(path) {
			return "", fmt.Errorf("truncated resource path escape")
		}
		switch path[i+1 : i+3] {
		case "25":
			b.WriteByte('%')
		case "3A":
			b.WriteByte(':')
		default:
			return "", fmt.Errorf("invalid resource path escape")
		}
		i += 2
	}
	return b.String(), nil
}

func requirementTags(r workflow.Requirements) (nostr.Tags, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var tags nostr.Tags
	escape := strings.NewReplacer("%", "%25", ":", "%3A")
	for _, x := range []struct {
		prefix      string
		constraints map[string]workflow.Constraint
	}{{"", r.Resources}, {"env", r.Environment}} {
		for _, path := range slices.Sorted(maps.Keys(x.constraints)) {
			for _, op := range slices.Sorted(maps.Keys(x.constraints[path])) {
				var value bytes.Buffer
				encoder := json.NewEncoder(&value)
				encoder.SetEscapeHTML(false)
				if err := encoder.Encode(x.constraints[path][op]); err != nil {
					return nil, err
				}
				tags = append(tags, nostr.Tag{"f", escape.Replace(x.prefix+path) + ":" + op + ":" + strings.TrimSuffix(value.String(), "\n")})
			}
		}
	}
	return tags, nil
}

func decodeUniqueJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := readJSON(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON")
	}
	return v, nil
}

func readJSON(d *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("JSON nesting exceeds limit")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("invalid object key")
			}
			if _, exists := m[key]; exists {
				return nil, fmt.Errorf("duplicate JSON object key")
			}
			v, err := readJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = v
		}
		_, err = d.Token()
		return m, err
	case json.Delim('['):
		var list = []any{}
		for d.More() {
			v, err := readJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err = d.Token()
		return list, err
	default:
		return token, nil
	}
}
