// Package config is the model of .plumber.yaml: the Go types the file
// decodes into and the built-in default configuration. The CLI and the
// platform both read .plumber.yaml through it.
//
// Every key of the file is snake_case. A control sits at its path in the
// provider's section, such as github.container.image_must_not_use_forbidden_tags.
// A file is read on top of Default, so a key the file leaves out keeps its
// default value.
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

// Config is a .plumber.yaml file.
type Config struct {
	// Version is the version of the file's format.
	Version string `json:"version"`
	// Extends names the configuration this one builds on. The only value is
	// plumber:default.
	Extends string `json:"extends,omitempty"`
	// Analyze holds the options that decide what a run checks.
	Analyze Analyze `json:"analyze,omitzero"`
	// Github holds the GitHub controls.
	Github *github.Github `json:"github,omitzero"`
	// Gitlab holds the GitLab controls.
	Gitlab *gitlab.Gitlab `json:"gitlab,omitzero"`
	// Mise holds the mise-en-place checks, on both providers.
	Mise *mise.Mise `json:"mise,omitzero"`
	// Capabilities declares the capabilities a run recognizes in the
	// pipeline, on top of the built-in ones.
	Capabilities []Capability `json:"capabilities,omitempty"`
}

// Analyze holds the analyze options that say what to check or how strict to
// be. A flag wins over its PLUMBER_ANALYZE_* variable, which wins over the
// file.
type Analyze struct {
	// ResolveDepth is how many levels of remote includes, components,
	// actions and reusable workflows a run fetches.
	ResolveDepth ResolveDepth `json:"resolve_depth,omitzero"`
	// Sanity runs the checks of the project's settings.
	Sanity bool `json:"sanity,omitzero"`
	// MinScore is the lowest score letter that passes, overall or per stage.
	MinScore *MinScore `json:"min_score,omitzero"`
	// MinPoints is the lowest score, from 0 to 100, that passes. When neither
	// min_points nor min_score is set, a run needs 100.
	MinPoints *float64 `json:"min_points,omitzero"`
	// FailWarnings turns configuration warnings into errors.
	FailWarnings bool `json:"fail_warnings,omitzero"`
	// Controls, when set, are the only controls that run.
	Controls []string `json:"controls,omitempty"`
	// SkipControls are controls that don't run.
	SkipControls []string `json:"skip_controls,omitempty"`
	// ScoreProfile is the scoring formula: v4 or v3.
	ScoreProfile string `json:"score_profile,omitempty"`
}

// ResolveDepth is a number of levels, or every level. In the file it is a
// non-negative integer or "max".
type ResolveDepth struct {
	// Levels is the number of levels when Max is false.
	Levels int
	// Max resolves every level.
	Max bool
}

const resolveDepthMax = "max"

// MarshalJSON writes "max" or the number of levels.
func (d ResolveDepth) MarshalJSON() ([]byte, error) {
	if d.Max {
		return json.Marshal(resolveDepthMax)
	}
	return json.Marshal(d.Levels)
}

// UnmarshalJSON reads "max" or a number of levels. A null changes nothing.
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

// MinScore is a score letter, A to E, for the whole score, or one letter per
// stage. In the file it is a letter or an object with static, depth and
// sanity keys.
type MinScore struct {
	// Overall is the letter of the whole score, when the file gives one
	// letter.
	Overall string `json:"-"`
	// Static is the letter of the static stage.
	Static string `json:"static,omitempty"`
	// Depth is the letter of the depth stage.
	Depth string `json:"depth,omitempty"`
	// Sanity is the letter of the sanity stage.
	Sanity string `json:"sanity,omitempty"`
}

// minScoreStages is MinScore without its JSON methods, to write the object of
// stage letters.
type minScoreStages MinScore

// MarshalJSON writes the letter, or the object of stage letters.
func (s MinScore) MarshalJSON() ([]byte, error) {
	if s.Overall != "" {
		return json.Marshal(s.Overall)
	}
	return json.Marshal(minScoreStages(s))
}

// UnmarshalJSON reads a letter or an object of stage letters. A letter may be
// lowercase or have spaces around it. A null changes nothing.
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

// scoreLetter returns s in uppercase and without the spaces around it, and
// whether that is a score letter, A to E.
func scoreLetter(s string) (string, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	return s, len(s) == 1 && s[0] >= 'A' && s[0] <= 'E'
}

// Capability names a capability and the recognizers that find it in a
// pipeline.
type Capability struct {
	// Name is the capability's name: 1 to 64 lowercase letters, digits,
	// underscores or hyphens.
	Name string `json:"name"`
	// Recognizers each find the capability by one or more patterns.
	Recognizers []Recognizer `json:"recognizers,omitzero"`
}

// Recognizer finds a capability by the patterns of its fields. It carries at
// least one pattern.
type Recognizer struct {
	// Tool is the name of the tool the recognizer reports.
	Tool string `json:"tool,omitempty"`
	// Images are patterns of container images.
	Images []string `json:"images,omitempty"`
	// Commands are patterns of script commands.
	Commands []string `json:"commands,omitempty"`
	// GitlabReportTypes are GitLab artifact report types.
	GitlabReportTypes []string `json:"gitlab_report_types,omitempty"`
	// GitlabIncludeTemplate are patterns of GitLab templates the pipeline
	// includes.
	GitlabIncludeTemplate []string `json:"gitlab_include_template,omitempty"`
	// GitlabIncludeComponent are patterns of GitLab components the pipeline
	// includes.
	GitlabIncludeComponent []string `json:"gitlab_include_component,omitempty"`
	// GitlabIncludeProject are patterns of GitLab projects the pipeline
	// includes files from.
	GitlabIncludeProject []string `json:"gitlab_include_project,omitempty"`
}
