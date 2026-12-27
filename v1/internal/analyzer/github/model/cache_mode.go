package model

import (
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type CacheMode struct {
	Value string `json:"value"`
	Line  int    `json:"line"`
}

func cacheMode(node *yaml.Node) *CacheMode {
	key, value := yamldoc.Entry(node, "cache-mode")
	if key == nil || value.Kind != yaml.ScalarNode || value.ShortTag() != textTag {
		return nil
	}
	return &CacheMode{Value: value.Value, Line: key.Line}
}
