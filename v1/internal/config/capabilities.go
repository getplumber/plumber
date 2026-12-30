package config

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	maxCapabilities     = 50
	maxRecognizers      = 32
	maxPatternsPerField = 64
	maxToolBytes        = 64
	maxPatternBytes     = 256
)

var capabilityName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

//go:embed capabilities.yaml
var capabilitiesYAML []byte

func BuiltinCapabilities() []Capability {
	var doc map[string]any
	if err := yaml.Unmarshal(capabilitiesYAML, &doc); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	var out []Capability
	if err := decode(doc["capabilities"], &out); err != nil {
		panic("the built-in capabilities.yaml doesn't decode: " + err.Error())
	}
	return out
}

func EffectiveCapabilities(declared []Capability) []Capability {
	out := slices.Clone(declared)
	for _, b := range BuiltinCapabilities() {
		if !slices.ContainsFunc(declared, func(d Capability) bool { return d.Name == b.Name }) {
			out = append(out, b)
		}
	}
	return out
}

func validateCapabilities(declared []Capability) error {
	if len(declared) > maxCapabilities {
		return fmt.Errorf("capabilities: at most %d capabilities", maxCapabilities)
	}
	seen := map[string]bool{}
	for _, c := range declared {
		if err := validateCapability(c); err != nil {
			return fmt.Errorf("capabilities: %q: %w", c.Name, err)
		}
		if seen[c.Name] {
			return fmt.Errorf("capabilities: %q is declared twice", c.Name)
		}
		seen[c.Name] = true
	}
	return nil
}

func validateCapability(c Capability) error {
	if !capabilityName.MatchString(c.Name) {
		return errors.New("a capability name is 1 to 64 lowercase letters, digits, underscores or hyphens")
	}
	if len(c.Recognizers) > maxRecognizers {
		return fmt.Errorf("at most %d recognizers", maxRecognizers)
	}
	for i, r := range c.Recognizers {
		if r.Tool != "" && !printable(r.Tool, maxToolBytes) {
			return fmt.Errorf("recognizer %d: tool is 1 to %d bytes with no control character", i, maxToolBytes)
		}
		count := 0
		for field, patterns := range r.fields() {
			if len(patterns) > maxPatternsPerField {
				return fmt.Errorf("recognizer %d: %s: at most %d patterns", i, field, maxPatternsPerField)
			}
			for _, p := range patterns {
				if !printable(p, maxPatternBytes) {
					return fmt.Errorf("recognizer %d: %s: pattern %q is 1 to %d bytes with no control character", i, field, p, maxPatternBytes)
				}
				if err := validateGlob(p); err != nil {
					return fmt.Errorf("recognizer %d: %s: pattern %q isn't a valid glob: %w", i, field, p, err)
				}
			}
			count += len(patterns)
		}
		if count == 0 {
			return fmt.Errorf("recognizer %d has no pattern", i)
		}
	}
	return nil
}

func (r Recognizer) fields() map[string][]string {
	return map[string][]string{
		"images":                   r.Images,
		"commands":                 r.Commands,
		"gitlab_report_types":      r.GitlabReportTypes,
		"gitlab_include_template":  r.GitlabIncludeTemplate,
		"gitlab_include_component": r.GitlabIncludeComponent,
		"gitlab_include_project":   r.GitlabIncludeProject,
		"gitlab_keywords":          r.GitlabKeywords,
		"github_actions":           r.GithubActions,
		"github_permissions":       r.GithubPermissions,
		"github_expressions":       r.GithubExpressions,
	}
}

func printable(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && !strings.ContainsFunc(s, unicode.IsControl)
}
