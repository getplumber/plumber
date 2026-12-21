package provider

import (
	"context"
	"fmt"

	"github.com/getplumber/plumber/v1/internal/git"
)

const (
	GitHub = "github"
	GitLab = "gitlab"
)

type Provider interface {
	fmt.Stringer
	Name() string
	Remote(ctx context.Context) (git.Remote, error)
	Close() error
}
