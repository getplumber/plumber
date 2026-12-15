package analyze

import (
	"fmt"
	"strings"

	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type analyzerFactory func(c *analyzeCommand, cfg *config.Config) (Analyzer, error)

type providerSpec struct {
	name, title  string
	host, suffix string
	short, long  string
	factory      analyzerFactory
}

var githubSpec = providerSpec{
	name:    "github",
	title:   "GitHub",
	host:    "github.com",
	suffix:  ".ghe.com",
	factory: newGitHub,
	short:   "Analyze the GitHub Actions workflows of a GitHub repository",
	long: `Analyze reads a GitHub repository at a ref through the API and checks its
GitHub Actions workflows. It writes the findings as JSON.

The target is owner/repo on github.com. On another host, such as GitHub
Enterprise, it is a URL or a git remote:
  owner/repo
  https://github.example.com/owner/repo
  git@github.example.com:owner/repo.git
The API is always called over https: an http:// target only names the host.
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit.

The ref is a branch, a tag or a commit SHA. It defaults to the repository's
default branch, or to HEAD when there is no target.

The token comes from GITHUB_TOKEN or GH_TOKEN.

Environment variables, below their flag and above .plumber.yaml:
  PLUMBER_ANALYZE_REF        --ref
  PLUMBER_ANALYZE_MIN_SCORE  --min-score

Exit codes: 0 when there is no finding, 1 when there are findings, 2 when the
input is wrong or the analysis fails.

Examples:
  plumber analyze github owner/repo
  plumber analyze github https://github.example.com/owner/repo --ref v1.2.0
  plumber analyze github --skip-controls container`,
}

var gitlabSpec = providerSpec{
	name:    "gitlab",
	title:   "GitLab",
	host:    "gitlab.com",
	factory: newGitLab,
	short:   "Analyze the .gitlab-ci.yml of a GitLab project",
	long: `Analyze reads a GitLab project at a ref through the API and checks its
.gitlab-ci.yml. It writes the findings as JSON.

The target is group/project on gitlab.com, with any subgroups. On a
self-managed host, it is a URL or a git remote:
  group/subgroup/project
  https://gitlab.example.com/group/project
  git@gitlab.example.com:group/project.git
The API is always called over https: an http:// target only names the host.
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit.

The ref is a branch, a tag or a commit SHA. It defaults to the project's
default branch, or to HEAD when there is no target.

The token comes from GITLAB_TOKEN.

Environment variables, below their flag and above .plumber.yaml:
  PLUMBER_ANALYZE_REF        --ref
  PLUMBER_ANALYZE_MIN_SCORE  --min-score

Exit codes: 0 when there is no finding, 1 when there are findings, 2 when the
input is wrong or the analysis fails.

Examples:
  plumber analyze gitlab group/project
  plumber analyze gitlab https://gitlab.example.com/group/project --ref v1.2.0
  plumber analyze gitlab --skip-controls container`,
}

var providers = []providerSpec{githubSpec, gitlabSpec}

func (p providerSpec) ownsHost(host string) bool {
	return host == p.host || p.suffix != "" && strings.HasSuffix(host, p.suffix)
}

func checkHost(p providerSpec, host string) error {
	for _, other := range providers {
		if other.name != p.name && other.ownsHost(host) {
			return fmt.Errorf("%s is a %s host: run plumber analyze %s", host, other.title, other.name)
		}
	}
	return nil
}

func newGitHub(c *analyzeCommand, cfg *config.Config) (Analyzer, error) {
	a, err := github.NewAnalyzer(*c.log, cfg.Github, c.target.host, c.target.path, c.ref, c.opts.Controls, c.opts.SkipControls)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func newGitLab(c *analyzeCommand, cfg *config.Config) (Analyzer, error) {
	a, err := gitlab.NewAnalyzer(*c.log, cfg.Gitlab, c.target.host, c.target.path, c.ref, c.opts.Controls, c.opts.SkipControls)
	if err != nil {
		return nil, err
	}
	return a, nil
}
