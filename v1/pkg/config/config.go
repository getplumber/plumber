package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	MinScore     *MinScore    `json:"min_score,omitzero"`
}

func (a Analyze) Validate() error {
	if a.MinScore != nil && a.MinScore.Depth != "" && a.ResolveDepth.Levels == 0 && !a.ResolveDepth.Max {
		return errors.New("min_score: a depth gate needs resolve_depth above 0")
	}
	return nil
}

type ResolveDepth struct {
	Levels int
	Max    bool
}

const resolveDepthMax = "max"

func ParseResolveDepth(s string) (ResolveDepth, error) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, resolveDepthMax) {
		return ResolveDepth{Max: true}, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return ResolveDepth{}, fmt.Errorf("resolve_depth: %q is neither a number nor %q", s, resolveDepthMax)
	}
	if n < 0 {
		return ResolveDepth{}, fmt.Errorf("resolve_depth: %d is negative", n)
	}
	return ResolveDepth{Levels: n}, nil
}

func (d ResolveDepth) MarshalJSON() ([]byte, error) {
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
		parsed, err := ParseResolveDepth(s)
		if err != nil {
			return err
		}
		*d = parsed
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
	Overall  string `json:"-"`
	Static   string `json:"static,omitempty"`
	Depth    string `json:"depth,omitempty"`
	Settings string `json:"settings,omitempty"`
}

type minScoreStages MinScore

func ParseMinScore(s string) (MinScore, error) {
	if !strings.Contains(s, "=") && !strings.Contains(s, ",") {
		overall, ok := scoreLetter(s)
		if !ok {
			return MinScore{}, fmt.Errorf("min_score: %q is not a letter from A to E", s)
		}
		return MinScore{Overall: overall}, nil
	}
	var out MinScore
	seen := map[string]bool{}
	for part := range strings.SplitSeq(s, ",") {
		stage, letter, ok := strings.Cut(part, "=")
		if !ok {
			return MinScore{}, fmt.Errorf("min_score: %q is not a stage=letter pair", strings.TrimSpace(part))
		}
		stage = strings.TrimSpace(stage)
		if seen[stage] {
			return MinScore{}, fmt.Errorf("min_score: stage %q given twice", stage)
		}
		seen[stage] = true
		if err := setStage(&out, stage, letter); err != nil {
			return MinScore{}, err
		}
	}
	return out, nil
}

func setStage(s *MinScore, stage, letter string) error {
	target, known := map[string]*string{"static": &s.Static, "depth": &s.Depth, "settings": &s.Settings}[stage]
	if !known {
		return fmt.Errorf("min_score: unknown stage %q (want static, depth or settings)", stage)
	}
	upper, ok := scoreLetter(letter)
	if !ok {
		return fmt.Errorf("min_score: %s: %q is not a letter from A to E", stage, letter)
	}
	*target = upper
	return nil
}

func (s MinScore) MarshalJSON() ([]byte, error) {
	if s.Overall != "" {
		return json.Marshal(s.Overall)
	}
	return json.Marshal(minScoreStages(s))
}

func (s *MinScore) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		parsed, err := ParseMinScore(text)
		if err != nil {
			return err
		}
		*s = parsed
		return nil
	}
	var stages map[string]string
	if err := json.Unmarshal(data, &stages); err != nil {
		return fmt.Errorf("min_score: neither a letter nor an object of stage letters: %w", err)
	}
	if len(stages) == 0 {
		return errors.New("min_score: no stage given (want static, depth or settings)")
	}
	var out MinScore
	for _, stage := range slices.Sorted(maps.Keys(stages)) {
		if err := setStage(&out, stage, stages[stage]); err != nil {
			return err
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
