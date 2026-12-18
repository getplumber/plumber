package gitlab

import (
	"context"
	"fmt"
	"sync"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

type connection interface {
	Session(ctx context.Context) (*providergitlab.Session, error)
}

type reader struct {
	log zerolog.Logger
	s   *providergitlab.Session

	mu    sync.Mutex
	reads map[source]func() ([]byte, error)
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
	return &reader{log: in.Log, s: s, reads: map[source]func() ([]byte, error){}}, nil
}
