package provider

import (
	"context"
	"io/fs"
)

const (
	GitHub = "github"
	GitLab = "gitlab"
)

type Provider interface {
	Name() string
	Files(ctx context.Context, paths []string) (fs.FS, error)
	Close() error
}
