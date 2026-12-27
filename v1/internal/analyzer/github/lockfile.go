package github

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func readLockfile(files fs.FS) (*model.Lockfile, error) {
	data, err := fs.ReadFile(files, model.LockfilePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // a repository without a lockfile is the usual case
	}
	if err != nil {
		return nil, err
	}
	lock, err := model.ParseLockfile(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", model.LockfilePath, err)
	}
	return lock, nil
}
