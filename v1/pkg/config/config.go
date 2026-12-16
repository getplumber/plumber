package config

import (
	"encoding/json"
	"errors"
	"fmt"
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
	MinScore *MinScore `json:"min_score,omitzero"`
}

type MinScore int

var gradeFloors = map[string]int{"A": 90, "B": 71, "C": 51, "D": 31, "E": 0}

func ParseMinScore(s string) (MinScore, error) {
	s = strings.TrimSpace(s)
	points, err := strconv.Atoi(s)
	if err == nil && points >= 0 && points <= 100 {
		return MinScore(points), nil
	}
	if floor, ok := gradeFloors[strings.ToUpper(s)]; ok {
		return 0, fmt.Errorf("min_score: %q is a grade: give points, %s starts at %d", s, strings.ToUpper(s), floor)
	}
	return 0, fmt.Errorf("min_score: %q is not a number from 0 to 100", s)
}

func (s MinScore) MarshalJSON() ([]byte, error) {
	return json.Marshal(int(s))
}

func (s *MinScore) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		var number float64
		if json.Unmarshal(data, &number) != nil {
			return errors.New("min_score: want a number from 0 to 100")
		}
		text = string(data)
	}
	parsed, err := ParseMinScore(text)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

func (s *MinScore) UnmarshalMapstructure(value any) error {
	return unmarshalMapstructure(value, s)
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
