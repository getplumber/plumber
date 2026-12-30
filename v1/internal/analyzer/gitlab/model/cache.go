package model

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Cache struct {
	Unprotect    *Keyword `json:"unprotect,omitempty"`
	Policy       string   `json:"policy,omitempty"`
	FallbackKeys []string `json:"fallback_keys,omitempty"`

	Plumber CacheFacts `json:"-"`
}

const defaultCacheKey = "default"

func (c *Config) caches(chain []ref, inherit *yaml.Node) []Cache {
	layers, resolved := c.layers(chain, "cache")
	if len(layers) == 0 && resolved {
		v, _ := c.resolve(c.keyword(nil, inherit, "cache"))
		layers = []ref{v}
	}
	switch {
	case len(layers) == 0:
		return nil
	case isMapping(layers[0]):
		return []Cache{c.cache(layers, 0)}
	}
	var out []Cache
	c.items(layers[0], func(r ref) {
		if isMapping(r) {
			out = append(out, c.cache([]ref{r}, len(out)))
		}
	})
	return out
}

func (c *Config) layers(from []ref, key string) (layers []ref, resolved bool) {
	for _, r := range from {
		v := c.value(r, key)
		switch {
		case v.node == nil:
		case isMapping(v):
			layers = append(layers, v)
		case len(layers) > 0:
			return layers, true
		default:
			if v, resolved = c.resolve(v); !resolved {
				return nil, false
			}
			return []ref{v}, true
		}
	}
	return layers, true
}

func isMapping(r ref) bool {
	return r.node != nil && r.node.Kind == yaml.MappingNode
}

func (c *Config) cache(layers []ref, index int) Cache {
	at := layers[0]
	out := Cache{
		Unprotect:    c.setting(c.first(layers, "unprotect")),
		FallbackKeys: c.stringList(c.first(layers, "fallback_keys")),
		Plumber: CacheFacts{
			File: at.file, Line: at.node.Line, Name: c.cacheName(layers, index),
			Stored: c.filled(c.first(layers, "paths")) || c.setting(c.first(layers, "untracked")).IsTrue(),
		},
	}
	if k := c.setting(c.first(layers, "policy")); k != nil {
		out.Policy = k.Value
	}
	return out
}

func (c *Config) filled(list ref) bool {
	list, resolved := c.resolve(list)
	return !resolved || list.node != nil && len(list.node.Content) > 0
}

func (c *Config) cacheName(layers []ref, index int) string {
	keys, resolved := c.layers(layers, "key")
	switch {
	case !resolved:
		return ""
	case len(keys) == 0:
		return defaultCacheKey
	case !isMapping(keys[0]):
		if key := c.setting(keys[0]); key != nil {
			return key.Value
		}
		return ""
	}
	name := strings.Join(append(c.stringList(c.first(keys, "files")), c.stringList(c.first(keys, "files_commits"))...), ", ")
	if prefix := c.setting(c.first(keys, "prefix")); prefix != nil {
		return prefix.Value + " of " + name
	}
	if index > 0 {
		return fmt.Sprintf("%s (cache %d)", name, index+1)
	}
	return name
}

var braces = regexp.MustCompile(`\$\{(\w+)\}\B`)

func (c *Config) expandCaches(j *Job) {
	lookup := c.lookup(nil, j.Variables)
	full := func(text string) string {
		return braces.ReplaceAllString(c.expand(text, j.Plumber.File, j.Plumber.Line, lookup), "$$$1")
	}
	for i := range j.Caches {
		cache := &j.Caches[i]
		cache.Policy, cache.Plumber.Name = full(cache.Policy), full(cache.Plumber.Name)
		for k, key := range cache.FallbackKeys {
			cache.FallbackKeys[k] = full(key)
		}
	}
}
