package gitlab

import (
	"cmp"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/runner"
	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

const (
	authorizedRunners = "authorized_runners"
	hostedHost        = "gitlab.com"
	maxCombinations   = 64
	maxWrapperBytes   = 256 << 10
)

var tagVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)

type runnerCheck struct {
	control.Toggle

	Verdicts []runner.Verdict `json:"verdicts"`
}

type runners struct {
	log      zerolog.Logger
	settings configgitlab.AuthorizedRunners
	declared []config.Capability
	host     string
	files    fs.FS
}

func (r runners) judge(controls []policy.Control, ci *model.Config) []policy.Control {
	out := slices.Clone(controls)
	for i, c := range out {
		j := slices.IndexFunc(c.Checks, func(k policy.Check) bool { return k.Name == authorizedRunners })
		if j < 0 {
			continue
		}
		out[i].Checks = slices.Clone(c.Checks)
		out[i].Checks[j].Config = runnerCheck{Enabled: r.settings.Enabled, Verdicts: r.verdicts(ci)}
	}
	return out
}

func (r runners) verdicts(ci *model.Config) []runner.Verdict {
	s := r.settings
	scope := runner.Scope(s.AppliesTo.Capabilities, s.AppliesTo.AllJobs)
	d := runner.Dialect{Span: tagVariable}
	switch {
	case r.host == hostedHost:
		d.Hosted, d.HostedBy, d.UntaggedHosted = []string{"saas-*"}, "a GitLab.com hosted runner", true
	case r.host == "" && s.ForbidGithubOrGitlabHostedRunners:
		r.log.Warn().Msg("gitlab: offline, the GitLab host isn't known, so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners")
	}
	settings := runner.Settings{Scope: scope, Forbidden: s.ForbiddenLabels, ForbidHosted: s.ForbidGithubOrGitlabHostedRunners}
	for _, e := range s.AuthorizedRunners {
		settings.Authorized = append(settings.Authorized, e.Labels)
	}
	var decls []capability.Compiled
	if scope != nil {
		inScope := slices.DeleteFunc(config.EffectiveCapabilities(r.declared), func(c config.Capability) bool { return !slices.Contains(scope, c.Name) })
		decls = capability.Compile(inScope, func(msg string) { r.log.Warn().Msg("gitlab: " + msg) })
	}
	read := r.wrappers()
	var jobs []runner.Job
	for _, j := range ci.Jobs {
		if j.Trigger {
			continue
		}
		runs := ci.Runs(j.Name)
		job := runner.Job{Name: j.Name, Asks: asks(j, runs)}
		if scope != nil {
			if job.Capabilities = capability.Recognize(decls, subjects(ci, j, runs, read)); job.Capabilities == nil {
				continue
			}
		}
		jobs = append(jobs, job)
	}
	return runner.NewRule(settings, d).Verdicts(jobs)
}

func subjects(ci *model.Config, j model.Job, runs model.Runs, read func(string) []string) *capability.Subjects {
	texts := make([]string, len(j.Scripts))
	for i, s := range j.Scripts {
		texts[i] = s.Text
	}
	s := &capability.Subjects{Keywords: runs.Keywords, Reports: runs.Reports, Lines: capability.Lines(texts)}
	img := j.Image
	if img == nil && j.InheritDefaultImage {
		img = ci.Default
	}
	if img != nil {
		s.Images = append(s.Images, capability.ImageKey(img.Ref))
	}
	for _, l := range s.Lines {
		if ref, ok := capability.ContainerRunImage(l); ok {
			s.Images = append(s.Images, capability.ImageKey(ref))
		}
	}
	switch j.Origin {
	case "template":
		s.Templates = []string{j.Include}
	case componentType:
		location, _, _ := strings.CutLast(j.Include, "@")
		s.Components = []string{location}
	case "project":
		if runs.Project != "" {
			s.Projects = []string{runs.Project}
		}
	}
	s.Wrapped = sync.OnceValue(func() []string {
		var lines []string
		var seen []string
		for _, text := range texts {
			for _, p := range capability.WrapperPaths(text) {
				if !slices.Contains(seen, p) {
					seen = append(seen, p)
					lines = append(lines, read(p)...)
				}
			}
		}
		return lines
	})
	return s
}

func (r runners) wrappers() func(string) []string {
	cache := map[string][]string{}
	return func(name string) []string {
		lines, ok := cache[name]
		if ok || r.files == nil {
			return lines
		}
		data, err := fs.ReadFile(r.files, name)
		switch {
		case err != nil:
			r.log.Debug().Msgf("gitlab: the script %s isn't read: %v", name, err)
		case len(data) > maxWrapperBytes:
			r.log.Debug().Msgf("gitlab: the script %s is over %d KiB and isn't read", name, maxWrapperBytes>>10)
		default:
			lines = capability.Lines([]string{string(data)})
		}
		cache[name] = lines
		return lines
	}
}

func asks(j model.Job, runs model.Runs) []runner.Ask {
	file, line := j.File, j.Line
	tags := make([]string, len(runs.Tags))
	for i, t := range runs.Tags {
		tags[i] = t.Value
	}
	if len(runs.Tags) > 0 {
		file, line = runs.Tags[0].File, runs.Tags[0].Line
	}
	combos := combinations(tags, runs.Matrix)
	if combos == nil {
		return []runner.Ask{{Labels: tags, File: file, Line: line}}
	}
	for i := range combos {
		combos[i].File, combos[i].Line = file, line
	}
	return combos
}

func combinations(tags []string, matrix []map[string]string) []runner.Ask {
	reads := slices.ContainsFunc(tags, func(t string) bool {
		return slices.ContainsFunc(tagVariable.FindAllStringSubmatch(t, -1), func(m []string) bool {
			return slices.ContainsFunc(matrix, func(c map[string]string) bool {
				_, ok := c[m[1]+m[2]+m[3]]
				return ok
			})
		})
	})
	if !reads {
		return nil
	}
	var out []runner.Ask
	for _, combo := range matrix {
		a := runner.Ask{Matrix: map[string]string{}}
		for _, t := range tags {
			a.Labels = append(a.Labels, tagVariable.ReplaceAllStringFunc(t, func(ref string) string {
				m := tagVariable.FindStringSubmatch(ref)
				v, ok := combo[m[1]+m[2]+m[3]]
				if !ok {
					return ref
				}
				a.Matrix[m[1]+m[2]+m[3]] = v
				return v
			}))
		}
		if !slices.ContainsFunc(out, func(o runner.Ask) bool { return slices.Equal(o.Labels, a.Labels) }) {
			out = append(out, a)
		}
	}
	if len(out) > maxCombinations {
		return nil
	}
	slices.SortStableFunc(out, func(a, b runner.Ask) int {
		return cmp.Compare(fmt.Sprint(a.Labels), fmt.Sprint(b.Labels))
	})
	return out
}
