package provider

import (
	"context"
	"io/fs"
)

type Provider interface {
	Name() string
	String() string
	Files(ctx context.Context) (fs.FS, error)
}
