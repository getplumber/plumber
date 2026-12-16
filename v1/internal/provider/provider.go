package provider

import (
	"context"
	"io/fs"
)

type Provider interface {
	Name() string
	String() string
	Files(ctx context.Context, patterns []string) (fs.FS, error)
	Close() error
}
