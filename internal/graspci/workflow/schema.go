package workflow

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

type schema func(*yaml.Node) error

func checkTypes(n *yaml.Node, s schema) error { return s(n) }
func expect(n *yaml.Node, what string) error  { return fmt.Errorf("line %d: expected %s", n.Line, what) }
func scalar(tag string) schema {
	return func(n *yaml.Node) error {
		if n.Kind != yaml.ScalarNode || n.Tag != tag || (tag == "!!str" && n.Value == "") {
			return expect(n, tag[2:])
		}
		return nil
	}
}
func oneOf(ss ...schema) schema {
	return func(n *yaml.Node) error {
		for _, s := range ss {
			if s(n) == nil {
				return nil
			}
		}
		return expect(n, "supported value")
	}
}
func list(s schema) schema {
	return func(n *yaml.Node) error {
		if n.Kind != yaml.SequenceNode {
			return expect(n, "sequence")
		}
		for _, v := range n.Content {
			if err := s(v); err != nil {
				return err
			}
		}
		return nil
	}
}
func mapping(s schema) schema {
	return func(n *yaml.Node) error {
		if n.Kind != yaml.MappingNode {
			return expect(n, "mapping")
		}
		for i := 1; i < len(n.Content); i += 2 {
			if err := s(n.Content[i]); err != nil {
				return err
			}
		}
		return nil
	}
}
func object(fields map[string]schema) schema {
	return func(n *yaml.Node) error {
		if n.Kind != yaml.MappingNode {
			return expect(n, "mapping")
		}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			s := fields[k.Value]
			if s == nil {
				return fmt.Errorf("line %d: unknown field %q", k.Line, k.Value)
			}
			if err := s(v); err != nil {
				return fmt.Errorf("%s: %w", k.Value, err)
			}
		}
		return nil
	}
}

var (
	textType         = scalar("!!str")
	boolType         = scalar("!!bool")
	intType          = scalar("!!int")
	durationType     = oneOf(intType, textType)
	texts            = list(textType)
	declarations     = mapping(oneOf(textType, object(map[string]schema{"path": textType, "storage": textType, "package": textType})))
	inputType        = oneOf(texts, mapping(object(map[string]schema{"allow-failure": boolType, "artifacts": mapping(textType), "outputs": mapping(textType)})))
	requirementsType = object(map[string]schema{"resources": mapping(mapping(oneOf(textType, boolType, intType))), "environment": mapping(mapping(oneOf(textType, boolType, intType)))})
	stepType         = oneOf(textType, mapping(object(map[string]schema{
		"run": textType, "build": textType, "cleanup": textType, "cache": textType, "secrets": texts, "artifacts": declarations, "if": conditionType, "continue-on-error": boolType,
	})))
	jobType = object(map[string]schema{
		"system": textType, "build": textType, "run": textType, "steps": list(stepType), "needs": texts, "if": conditionType, "inputs": inputType,
		"continue-on-error": boolType, "artifacts": declarations, "public-outputs": mapping(textType), "secrets": texts,
		"requirements": requirementsType, "environment": textType, "concurrency": object(map[string]schema{"group": textType, "cancel-in-progress": boolType}),
		"cancellation": object(map[string]schema{"grace": durationType}), "timeout": durationType,
	})
	workflowSchema = object(map[string]schema{
		"version": intType, "name": textType, "system": textType, "on": oneOf(textType, texts, mapping(oneOf(scalar("!!null"), mapping(oneOf(textType, texts))))), "jobs": mapping(jobType),
		"requirements": requirementsType, "environment": textType, "reuse": textType,
		"needs-workflows": mapping(oneOf(textType, object(map[string]schema{"file": textType, "wait": textType}))),
		"concurrency":     object(map[string]schema{"cancel-superseded-pr-runs": boolType}),
	})
)

func conditionType(n *yaml.Node) error {
	return object(map[string]schema{"all": list(conditionType), "any": list(conditionType), "result": textType, "in": texts,
		"output": object(map[string]schema{"job": textType, "name": textType}), "equals": func(n *yaml.Node) error {
			if n.Tag != "!!str" {
				return expect(n, "string")
			}
			return nil
		}, "exists": boolType})(n)
}
