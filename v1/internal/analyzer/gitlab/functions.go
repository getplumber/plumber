package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/control/functions"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func functionSources(cfg configgitlab.FunctionAuthorizedSources) check.Check {
	settings := functions.AuthorizedSourcesSettings{
		TrustedFunctions:        cfg.TrustedFunctions,
		TrustSameGroupFunctions: cfg.TrustSameGroupFunctions,
	}
	return check.New("authorized_sources", "gitlab.functions.authorized_sources", cfg, func(doc *Document) (any, error) {
		return functions.AuthorizedSourcesInput(remoteFunctions(doc.CI), projectOf(doc.Project), settings), nil
	}).Reads(pipeline, check.Optional(project))
}

func remoteFunctions(ci *model.Config) []functions.Function {
	var out []functions.Function
	for _, job := range ci.Jobs {
		for _, fn := range job.Functions {
			if fn.Kind == model.Remote {
				out = append(out, functions.Function{Ref: fn.Ref, Job: job.Name, File: fn.File, Line: fn.Line})
			}
		}
	}
	return out
}

func projectOf(p *model.Project) *functions.Project {
	if p == nil {
		return nil
	}
	return &functions.Project{Path: p.Path, Host: p.Host, RegistryHost: p.RegistryHost}
}
