package analyzer

import (
	"context"
	"errors"
	"io/fs"
	"path"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Input struct {
	Log      zerolog.Logger
	Files    fs.FS
	Provider provider.Provider
	Config   *config.Config
}

func (in Input) Offline() bool { return in.Provider == nil }

type Analyzer interface {
	Name() string
	Block() string
	Paths() []string
	Controls(cfg *config.Config) []policy.Control
	Applies(in Input) bool
	Run(ctx context.Context, in Input, controls []policy.Control) ([]finding.Finding, error)
}

type Files struct{ FS fs.FS }

func (f Files) ReadFile(name string) ([]byte, error) { return fs.ReadFile(f.FS, name) }

func (f Files) ReadDir(dir string) []string {
	entries, err := fs.ReadDir(f.FS, dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	return out
}

func Exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return !errors.Is(err, fs.ErrNotExist) && err == nil
}
