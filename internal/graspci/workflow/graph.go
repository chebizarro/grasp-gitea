package workflow

import (
	"fmt"
	"slices"
	"strings"
)

const maxWorkflows = 64
const maxEdges = 8192

func SplitNeed(ref string) (alias, job, step string, err error) {
	path, step, hasStep := strings.Cut(ref, "#")
	if hasStep && !validName(step) {
		err = fmt.Errorf("invalid step dependency %q", ref)
		return
	}
	alias, job, hasAlias := strings.Cut(path, ".")
	if !hasAlias {
		job, alias = alias, ""
	}
	if !validName(job) || (hasAlias && !validName(alias)) {
		err = fmt.Errorf("invalid job dependency %q", ref)
	}
	return
}

func validateGraph(workflows map[string]*Workflow, cross bool) error {
	if len(workflows) > maxWorkflows {
		return fmt.Errorf("too many workflows")
	}
	type node struct{ file, id string } // empty id is the workflow completion node
	successors := map[node][]node{}
	indegree := map[node]int{}
	edges := 0
	add := func(from, to node) error {
		edges++
		if edges > maxEdges {
			return fmt.Errorf("workflow graph exceeds edge limit")
		}
		successors[from] = append(successors[from], to)
		indegree[to]++
		return nil
	}
	for file, w := range workflows {
		if w == nil {
			return fmt.Errorf("missing workflow %q", file)
		}
		terminal := node{file, ""}
		indegree[terminal] += 0
		// Barrier node represents workflow-level wait; it is distinct from job
		// and completion nodes so cycles are found without expanding a cross product.
		barrier := node{file, "*"}
		indegree[barrier] += 0
		referenced := map[string]bool{}
		for id, job := range w.Jobs {
			current := node{file, id}
			indegree[current] += 0
			if err := add(barrier, current); err != nil {
				return err
			}
			if err := add(current, terminal); err != nil {
				return err
			}
			for _, ref := range job.Needs {
				alias, dep, step, err := SplitNeed(ref)
				if err != nil {
					return err
				}
				upstream := w
				upstreamFile := file
				if alias != "" {
					need, ok := w.NeedsWorkflows[alias]
					if !ok {
						return fmt.Errorf("unknown workflow dependency alias %q", alias)
					}
					referenced[alias] = true
					if !cross {
						continue
					}
					upstreamFile = need.File
					upstream = workflows[upstreamFile]
					if upstream == nil {
						return fmt.Errorf("missing dependency workflow %q", upstreamFile)
					}
				}
				producer := upstream.Jobs[dep]
				if producer == nil || (step != "" && !slices.ContainsFunc(producer.Steps, func(s Step) bool { return s.ID == step })) {
					return fmt.Errorf("unknown dependency %q for job %q", ref, id)
				}
				if err := add(node{upstreamFile, dep}, current); err != nil {
					return err
				}
			}
		}
		for alias, need := range w.NeedsWorkflows {
			if need.Wait == "referenced" && !referenced[alias] {
				return fmt.Errorf("workflow dependency %q has no referenced consumer", alias)
			}
			if !cross {
				continue
			}
			if workflows[need.File] == nil {
				return fmt.Errorf("missing dependency workflow %q", need.File)
			}
			// Even referenced dependencies must form an acyclic workflow-level
			// relation: resolving prerequisite runs must not recurse forever.
			if err := add(node{need.File, "*"}, barrier); err != nil {
				return err
			}
			if need.Wait != "referenced" {
				if err := add(node{need.File, ""}, barrier); err != nil {
					return err
				}
			}
		}
	}
	var ready []node
	for n, d := range indegree {
		if d == 0 {
			ready = append(ready, n)
		}
	}
	for i := 0; i < len(ready); i++ {
		for _, next := range successors[ready[i]] {
			indegree[next]--
			if indegree[next] == 0 {
				ready = append(ready, next)
			}
		}
	}
	if len(ready) != len(indegree) {
		return fmt.Errorf("cyclic workflow graph")
	}
	return nil
}
