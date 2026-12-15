package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/pkg/config/github"
	"github.com/getplumber/plumber/v1/pkg/config/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config/mise"
)

type Config struct {
	Version      string         `json:"version"`
	Analyze      Analyze        `json:"analyze,omitzero"`
	Github       *github.Github `json:"github,omitzero"`
	Gitlab       *gitlab.Gitlab `json:"gitlab,omitzero"`
	Mise         *mise.Mise     `json:"mise,omitzero"`
	Capabilities []Capability   `json:"capabilities,omitempty"`
}

type Analyze struct {
	ResolveDepth ResolveDepth `json:"resolve_depth,omitzero"`
	Sanity       bool         `json:"sanity,omitzero"`
	MinScore     *MinScore    `json:"min_score,omitzero"`
	MinPoints    *float64     `json:"min_points,omitzero"`
	FailWarnings bool         `json:"fail_warnings,omitzero"`
	Controls     []string     `json:"controls,omitempty"`
	SkipControls []string     `json:"skip_controls,omitempty"`
	ScoreProfile string       `json:"score_profile,omitempty"`
}

type ResolveDepth struct {
	Levels int
	Max    bool
}

const resolveDepthMax = "max"

func (d *ResolveDepth) MarshalJSON() ([]byte, error) {
	if d.Max {
		return json.Marshal(resolveDepthMax)
	}
	return json.Marshal(d.Levels)
}

func (d *ResolveDepth) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if s != resolveDepthMax {
			return fmt.Errorf("resolve_depth: %q is neither a number nor %q", s, resolveDepthMax)
		}
		*d = ResolveDepth{Max: true}
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return fmt.Errorf("resolve_depth: %w", err)
	}
	if n < 0 {
		return fmt.Errorf("resolve_depth: %d is negative", n)
	}
	*d = ResolveDepth{Levels: n}
	return nil
}

func (d *ResolveDepth) UnmarshalMapstructure(value any) error {
	return unmarshalMapstructure(value, d)
}

type MinScore struct {
	Overall string `json:"-"`
	Static  string `json:"static,omitempty"`
	Depth   string `json:"depth,omitempty"`
	Sanity  string `json:"sanity,omitempty"`
}

type minScoreStages MinScore

func (s *MinScore) MarshalJSON() ([]byte, error) {
	if s.Overall != "" {
		return json.Marshal(s.Overall)
	}
	return json.Marshal(minScoreStages(s))
}

func (s *MinScore) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var letter string
	if err := json.Unmarshal(data, &letter); err == nil {
		overall, ok := scoreLetter(letter)
		if !ok {
			return fmt.Errorf("min_score: %q is not a letter from A to E", letter)
		}
		*s = MinScore{Overall: overall}
		return nil
	}
	var stages map[string]string
	if err := json.Unmarshal(data, &stages); err != nil {
		return fmt.Errorf("min_score: neither a letter nor an object of stage letters: %w", err)
	}
	if len(stages) == 0 {
		return errors.New("min_score: no stage given (want static, depth or sanity)")
	}
	var out MinScore
	for _, stage := range slices.Sorted(maps.Keys(stages)) {
		letter, ok := scoreLetter(stages[stage])
		switch stage {
		case "static":
			out.Static = letter
		case "depth":
			out.Depth = letter
		case "sanity":
			out.Sanity = letter
		default:
			return fmt.Errorf("min_score: unknown stage %q (want static, depth or sanity)", stage)
		}
		if !ok {
			return fmt.Errorf("min_score: %s: %q is not a letter from A to E", stage, stages[stage])
		}
	}
	*s = out
	return nil
}

func (s *MinScore) UnmarshalMapstructure(value any) error {
	return unmarshalMapstructure(value, s)
}

func scoreLetter(s string) (string, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	return s, len(s) == 1 && s[0] >= 'A' && s[0] <= 'E'
}

type Capability struct {
	Name        string       `json:"name"`
	Recognizers []Recognizer `json:"recognizers,omitzero"`
}

type Recognizer struct {
	Tool                   string   `json:"tool,omitempty"`
	Images                 []string `json:"images,omitempty"`
	Commands               []string `json:"commands,omitempty"`
	GitlabReportTypes      []string `json:"gitlab_report_types,omitempty"`
	GitlabIncludeTemplate  []string `json:"gitlab_include_template,omitempty"`
	GitlabIncludeComponent []string `json:"gitlab_include_component,omitempty"`
	GitlabIncludeProject   []string `json:"gitlab_include_project,omitempty"`
	GitlabKeywords         []string `json:"gitlab_keywords,omitempty"`
	GithubActions          []string `json:"github_actions,omitempty"`
	GithubPermissions      []string `json:"github_permissions,omitempty"`
	GithubExpressions      []string `json:"github_expressions,omitempty"`
}
