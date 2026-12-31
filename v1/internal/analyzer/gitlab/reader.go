package gitlab

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

const gitlabHost = "gitlab.com"

type connection interface {
	Session(ctx context.Context) (*providergitlab.Session, error)
}

type reader struct {
	log      zerolog.Logger
	degraded *analyzer.Degraded
	s        *providergitlab.Session

	mu    sync.Mutex
	reads map[source]func() ([]byte, error)

	catalogs map[string]func() ([]release, error)
}

func newReader(ctx context.Context, in analyzer.Input) (*reader, error) {
	c, ok := in.Provider.(connection)
	if !ok {
		return nil, fmt.Errorf("%s gives no GitLab session", in.Provider.Name())
	}
	s, err := c.Session(ctx)
	if err != nil {
		return nil, err
	}
	return &reader{log: in.Log, degraded: in.Degraded, s: s, reads: map[source]func() ([]byte, error){}, catalogs: map[string]func() ([]release, error){}}, nil
}

func (r *reader) describe() model.Project {
	host := strings.ToLower(r.s.Host)
	registry := "registry." + host
	if prefix := strings.TrimSpace(r.s.Project.ContainerRegistryImagePrefix); prefix != "" {
		registry, _, _ = strings.Cut(strings.ToLower(prefix), "/")
	}
	return model.Project{Path: r.s.Project.PathWithNamespace, Host: host, RegistryHost: registry, DefaultBranch: r.s.Project.DefaultBranch}
}

func (r *reader) noteRegistry() {
	if r.s.Anonymous && r.s.Project.ContainerRegistryImagePrefix == "" && !strings.EqualFold(r.s.Host, gitlabHost) {
		r.degraded.NotRead("the address of the container registry", "GitLab doesn't show it without a token, so "+r.describe().RegistryHost+" is used")
	}
}
