// Package provider defines what a run needs from a forge, and counts its API requests.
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
