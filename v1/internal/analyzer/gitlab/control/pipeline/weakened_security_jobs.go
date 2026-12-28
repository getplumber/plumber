package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type weakenedJobsInput struct {
	Jobs   []securityJob        `json:"jobs"`
	Config weakenedJobsSettings `json:"config"`
}

type securityJob struct {
	originJob

	AllowFailure *model.Keyword  `json:"allow_failure,omitempty"`
	When         *model.Keyword  `json:"when,omitempty"`
	Rules        []model.Keyword `json:"rules"`
	OwnRules     bool            `json:"own_rules"`
}

type weakenedJobsSettings struct {
	SecurityJobPatterns     []string `json:"security_job_patterns"`
	AllowFailureMustBeFalse bool     `json:"allow_failure_must_be_false"`
	WhenMustNotBeManual     bool     `json:"when_must_not_be_manual"`
	RulesMustNotBeRedefined bool     `json:"rules_must_not_be_redefined"`
}

func WeakenedSecurityJobs(cfg configgitlab.WeakenedSecurityJobs) check.Check {
	return check.New("weakened_security_jobs", "gitlab.pipeline.weakened_security_jobs", cfg, func(doc *document.Document) (any, error) {
		return weakenedJobsOf(doc, cfg), nil
	}).Reads(need.Pipeline)
}

func weakenedJobsOf(doc *document.Document, cfg configgitlab.WeakenedSecurityJobs) weakenedJobsInput {
	in := weakenedJobsInput{
		Jobs: []securityJob{},
		Config: weakenedJobsSettings{
			SecurityJobPatterns:     append([]string{}, cfg.SecurityJobPatterns...),
			AllowFailureMustBeFalse: cfg.AllowFailureMustBeFalse.Enabled,
			WhenMustNotBeManual:     cfg.WhenMustNotBeManual.Enabled,
			RulesMustNotBeRedefined: cfg.RulesMustNotBeRedefined.Enabled,
		},
	}
	for _, job := range doc.CI.Jobs {
		in.Jobs = append(in.Jobs, securityJob{
			originJob:    originOf(job),
			AllowFailure: job.AllowFailure,
			When:         job.When,
			Rules:        append([]model.Keyword{}, job.Plumber.RuleWhens...),
			OwnRules:     job.Plumber.OwnRules,
		})
	}
	return in
}
