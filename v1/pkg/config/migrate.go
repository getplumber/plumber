package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

type Migration struct {
	Data     []byte
	Current  bool
	Comments bool
}

type UnknownKeysError struct {
	Keys []string
}

func (e *UnknownKeysError) Error() string {
	return fmt.Sprintf(`these keys have no v1 name: %s: delete them, then run "plumber config migrate" again`, strings.Join(e.Keys, ", "))
}

const (
	v0Controls      = "controls"
	versionKey      = "version"
	includeDefaults = "include_plumber_defaults"
	enabledKey      = "enabled"
)

var (
	errNotMapping   = errors.New("the configuration is not a mapping")
	errBothControls = errors.New("both controls and gitlab.controls are set: merge them under gitlab.controls")
	droppedKeys     = []string{versionKey, "extends", "engine"}
	droppedFields   = []string{
		"github.workflow.jobs.weakened_security_jobs.rules_must_not_be_redefined",
		"github.workflow.jobs.weakened_security_jobs.when_must_not_be_manual",
	}
)

type migration struct {
	sources  map[string]string
	claimed  map[string]bool
	includes map[string]any
	unknown  []string
}

type allowlist struct {
	path, list string
	defaults   func(*Config) any
}

var allowlists = []allowlist{
	{path: "github.workflow.uses.authorized_sources", list: "trusted_github_actions", defaults: func(c *Config) any { return c.Github.Workflow.Uses.AuthorizedSources }},
	{path: "gitlab.ci.image.authorized_sources", list: "trusted_urls", defaults: func(c *Config) any { return c.Gitlab.CI.Image.AuthorizedSources }},
}

func Migrate(data []byte) (Migration, error) {
	v0, comments, err := parseV0(data)
	if err != nil {
		return Migration{}, err
	}
	current, err := migrateVersion(v0[versionKey])
	if err != nil {
		return Migration{}, err
	}
	if current && !hasV0Keys(v0) {
		return Migration{Current: true, Comments: comments}, nil
	}
	if gitlab, ok := v0["gitlab"].(map[string]any); ok && v0[v0Controls] != nil && gitlab[v0Controls] != nil {
		return Migration{}, errBothControls
	}
	m := &migration{sources: map[string]string{versionKey: versionKey}, claimed: map[string]bool{}, includes: map[string]any{}}
	out := map[string]any{versionKey: Version}
	err = m.walk(v0, configSchema(), "", "", out)
	if err != nil {
		return Migration{}, err
	}
	if len(m.unknown) > 0 {
		slices.Sort(m.unknown)
		return Migration{}, &UnknownKeysError{Keys: m.unknown}
	}
	keepV0Meaning(out, v0, m.includes)
	encoded, err := encode(out)
	if err != nil {
		return Migration{}, err
	}
	return Migration{Data: encoded, Comments: comments}, nil
}

func parseV0(data []byte) (v0 map[string]any, comments bool, err error) {
	var doc yaml.Node
	err = yaml.Unmarshal(data, &doc)
	if err != nil {
		return nil, false, fmt.Errorf("parse the configuration: %w", err)
	}
	var decoded any
	if doc.Kind != 0 {
		err = doc.Decode(&decoded)
		if err != nil {
			return nil, false, fmt.Errorf("parse the configuration: %w", err)
		}
	}
	err = stringKeys(decoded, "")
	if err != nil {
		return nil, false, err
	}
	v0, ok := decoded.(map[string]any)
	if !ok && decoded != nil {
		return nil, false, errNotMapping
	}
	return v0, hasComments(&doc), nil
}

func migrateVersion(version any) (bool, error) {
	if version == nil || isV0Version(version) {
		return false, nil
	}
	err := versionError(version)
	return err == nil, err
}

func hasV0Keys(v0 map[string]any) bool {
	return slices.ContainsFunc(v0Keys, func(key string) bool {
		section, name, nested := strings.Cut(key, ".")
		if !nested {
			_, ok := v0[section]
			return ok
		}
		m, ok := v0[section].(map[string]any)
		if !ok {
			return false
		}
		_, ok = m[name]
		return ok
	})
}

func hasComments(n *yaml.Node) bool {
	if n.HeadComment != "" || n.LineComment != "" || n.FootComment != "" {
		return true
	}
	return slices.ContainsFunc(n.Content, hasComments)
}

func (m *migration) walk(v0 map[string]any, s *schema, from, to string, out map[string]any) error {
	for _, key := range slices.Sorted(maps.Keys(v0)) {
		keyFrom := jsonkey.Join(from, key)
		if from == "" && slices.Contains(droppedKeys, key) {
			continue
		}
		provider := from
		if from == "" {
			provider = "gitlab"
		}
		if key == v0Controls && controlPaths[provider] != nil {
			if err := m.controls(v0[key], keyFrom, provider, out); err != nil {
				return err
			}
			continue
		}
		name := v1Key(key)
		if name == includeDefaults && slices.ContainsFunc(allowlists, func(a allowlist) bool { return a.path == to }) {
			m.includes[to] = v0[key]
			continue
		}
		if slices.Contains(droppedFields, jsonkey.Join(to, name)) {
			continue
		}
		child, ok := s.keys[name]
		if !ok {
			m.unknown = append(m.unknown, keyFrom)
			continue
		}
		if err := m.put(out, name, v0[key], child, keyFrom, jsonkey.Join(to, name)); err != nil {
			return err
		}
	}
	return nil
}

func (m *migration) controls(value any, from, provider string, out map[string]any) error {
	controls, ok := value.(map[string]any)
	if !ok {
		if value != nil {
			m.unknown = append(m.unknown, from)
		}
		return nil
	}
	if from == v0Controls {
		var err error
		if out, err = m.section(out, provider, from, provider); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(controls)) {
		nameFrom := jsonkey.Join(from, name)
		path, ok := controlPaths[provider][name]
		if !ok {
			m.unknown = append(m.unknown, nameFrom)
			continue
		}
		section, at, s := out, provider, configSchema().keys[provider]
		keys := strings.Split(path, ".")
		last := len(keys) - 1
		for _, key := range keys[:last] {
			at = jsonkey.Join(at, key)
			var err error
			if section, err = m.section(section, key, nameFrom, at); err != nil {
				return err
			}
			s = s.keys[key]
		}
		if err := m.put(section, keys[last], controls[name], s.keys[keys[last]], nameFrom, jsonkey.Join(at, keys[last])); err != nil {
			return err
		}
	}
	return nil
}

func (m *migration) put(out map[string]any, key string, value any, s *schema, from, to string) error {
	if m.claimed[to] {
		return m.duplicate(from, to)
	}
	m.claimed[to] = true
	v0, isMap := value.(map[string]any)
	if s == nil || !isMap {
		if _, exists := out[key]; exists {
			return m.duplicate(from, to)
		}
		m.sources[to] = from
		if list, ok := value.([]any); ok && s != nil {
			var err error
			if value, err = m.list(list, s, from, to); err != nil {
				return err
			}
		}
		out[key] = value
		return nil
	}
	section, err := m.section(out, key, from, to)
	if err != nil {
		return err
	}
	return m.walk(v0, s, from, to, section)
}

func (m *migration) section(out map[string]any, key, from, to string) (map[string]any, error) {
	if _, ok := out[key]; !ok {
		out[key] = map[string]any{}
		m.sources[to] = from
	}
	section, ok := out[key].(map[string]any)
	if !ok {
		return nil, m.duplicate(from, to)
	}
	return section, nil
}

func (m *migration) list(items []any, s *schema, from, to string) ([]any, error) {
	out := make([]any, len(items))
	for i, item := range items {
		v0, ok := item.(map[string]any)
		if !ok {
			out[i] = item
			continue
		}
		section := map[string]any{}
		if err := m.walk(v0, s, indexPath(from, i), indexPath(to, i), section); err != nil {
			return nil, err
		}
		out[i] = section
	}
	return out, nil
}

func indexPath(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

func (m *migration) duplicate(from, to string) error {
	return fmt.Errorf("%s and %s both become %s", m.sources[to], from, to)
}

func stringKeys(value any, path string) error {
	switch v := value.(type) {
	case map[any]any:
		return fmt.Errorf("%s has a key that is not a string", cmp.Or(path, "the configuration"))
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			if err := stringKeys(v[key], jsonkey.Join(path, key)); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range v {
			if err := stringKeys(item, indexPath(path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func keepV0Meaning(out, v0, includes map[string]any) {
	_, overlay := v0["extends"]
	enableMise(out, !overlay)
	def := Default()
	for _, a := range allowlists {
		path := strings.Split(a.path, ".")
		alone := overlay && includes[a.path] == false
		section := sectionAt(out, path, alone)
		if section == nil {
			continue
		}
		defaults := fieldsOf(reflect.ValueOf(a.defaults(def)))
		list, ok := section[a.list].([]any)
		switch {
		case !overlay:
			emptyMissing(section, defaults)
		case alone && !ok:
			section[a.list] = []any{}
		case ok && !alone:
			section[a.list] = union(defaults[a.list], list)
		}
		pruneEmpty(out, path)
	}
}

func sectionAt(out map[string]any, path []string, create bool) map[string]any {
	for _, key := range path {
		next, ok := out[key].(map[string]any)
		if !ok && !create {
			return nil
		}
		if !ok {
			next = map[string]any{}
			out[key] = next
		}
		out = next
	}
	return out
}

func pruneEmpty(out map[string]any, path []string) {
	child, ok := out[path[0]].(map[string]any)
	if !ok {
		return
	}
	if len(path) > 1 {
		pruneEmpty(child, path[1:])
	}
	if len(child) == 0 {
		delete(out, path[0])
	}
}

func fieldsOf(def reflect.Value) map[string]reflect.Value {
	fields := map[string]reflect.Value{}
	for key, f := range jsonkey.Fields(def.Type()) {
		fields[key] = def.FieldByIndex(f.Index)
	}
	return fields
}

func union(defaults reflect.Value, list []any) []any {
	out := make([]any, 0, defaults.Len()+len(list))
	for i := range defaults.Len() {
		out = append(out, defaults.Index(i).Interface())
	}
	for _, item := range list {
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func emptyMissing(out map[string]any, defaults map[string]reflect.Value) {
	for key, d := range defaults {
		if _, ok := out[key]; ok || key == enabledKey {
			continue
		}
		switch {
		case d.Kind() == reflect.Slice && d.Len() > 0:
			out[key] = []any{}
		case d.Kind() == reflect.Bool && d.Bool():
			out[key] = false
		}
	}
}

func enableMise(out map[string]any, legacy bool) {
	mise, ok := out["mise"].(map[string]any)
	if !ok {
		return
	}
	setDefault(mise, enabledKey, legacy)
	s := configSchema().keys["mise"]
	for _, key := range s.order {
		if child := s.keys[key]; child == nil || !present(child.keys, enabledKey) {
			continue
		}
		if check, ok := mise[key].(map[string]any); ok {
			setDefault(check, enabledKey, true)
		} else if legacy && mise[key] == nil {
			mise[key] = map[string]any{enabledKey: false}
		}
	}
}

func present[V any](m map[string]V, key string) bool {
	_, ok := m[key]
	return ok
}

func setDefault(m map[string]any, key string, value any) {
	if !present(m, key) {
		m[key] = value
	}
}

func encode(out map[string]any) ([]byte, error) {
	root, err := yamlNode(out, configSchema())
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

func yamlNode(value any, s *schema) (*yaml.Node, error) {
	if s == nil {
		return leafNode(value)
	}
	switch v := value.(type) {
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode}
		for _, key := range s.order {
			child, ok := v[key]
			if !ok {
				continue
			}
			value, err := yamlNode(child, s.keys[key])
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
