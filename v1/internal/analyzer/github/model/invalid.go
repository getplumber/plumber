package model

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func validate(root *yaml.Node) *yamldoc.Problem {
	if problem := validateKeys(root); problem != nil {
		return problem
	}
	if root.Kind != yaml.MappingNode {
		return &yamldoc.Problem{Line: root.Line, Message: "a workflow is a mapping"}
	}
	if jobs := yamldoc.Value(root, "jobs"); jobs != nil && jobs.Kind != yaml.MappingNode {
		return &yamldoc.Problem{Line: jobs.Line, Message: "jobs is a mapping"}
	}
	if name := yamldoc.Value(root, "name"); name != nil && name.Kind != yaml.ScalarNode {
		return &yamldoc.Problem{Line: name.Line, Message: "name is a string"}
	}
	return nil
}

func validateKeys(n *yaml.Node) *yamldoc.Problem {
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := yamldoc.Resolve(n.Content[i])
			if key.Kind != yaml.ScalarNode {
				return &yamldoc.Problem{Line: n.Content[i].Line, Message: "a key is a string"}
			}
			name := strings.ToLower(key.Value)
			if seen[name] {
				return &yamldoc.Problem{Line: n.Content[i].Line, Message: fmt.Sprintf("the key %q is already defined", key.Value)}
			}
			seen[name] = true
		}
	}
	for _, child := range n.Content {
		if problem := validateKeys(child); problem != nil {
			return problem
		}
	}
	return nil
}
