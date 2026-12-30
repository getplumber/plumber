package config

import (
	"bytes"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

func EncodeYAML(settings map[string]any) ([]byte, error) {
	root, err := yamlNode(settings, FileSchema())
	if err != nil {
		return nil, fmt.Errorf("encode the configuration: %w", err)
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(root), enc.Close()); err != nil {
		return nil, fmt.Errorf("encode the configuration: %w", err)
	}
	return b.Bytes(), nil
}

func yamlNode(value any, s *Schema) (*yaml.Node, error) {
	if s == nil {
		return leafNode(value)
	}
	switch v := value.(type) {
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode}
		for _, key := range s.Order {
			child, ok := v[key]
			if !ok {
				continue
			}
			value, err := yamlNode(child, s.Keys[key])
			if err != nil {
				return nil, err
			}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, value)
		}
		return n, nil
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range v {
			value, err := yamlNode(item, s)
			if err != nil {
				return nil, err
			}
			n.Content = append(n.Content, value)
		}
		return n, nil
	}
	return leafNode(value)
}

func leafNode(value any) (*yaml.Node, error) {
	var n yaml.Node
	return &n, n.Encode(value)
}
