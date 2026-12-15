package gitrepo

import (
	"errors"
	"fmt"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

var (
	ErrNotClone = errors.New("not a git clone")
	ErrNoOrigin = errors.New("no origin remote")
	ErrNoCommit = errors.New("no commit")
)

type Repo struct {
	repo *git.Repository
}

func Open(dir string) (*Repo, error) {
	r, err := git.PlainOpenWithOptions(dir, &git.PlainOpenOptions{DetectDotGit: true, EnableDotGitCommonDir: true})
	if errors.Is(err, git.ErrRepositoryNotExists) {
		return nil, ErrNotClone
	}
	if err != nil {
		return nil, fmt.Errorf("open the clone at %s: %w", dir, err)
	}
	return &Repo{repo: r}, nil
}

func (r *Repo) Origin() (string, error) {
	remote, err := r.repo.Remote("origin")
	if errors.Is(err, git.ErrRemoteNotFound) {
		return "", ErrNoOrigin
	}
	if err != nil {
		return "", fmt.Errorf("read the origin remote: %w", err)
	}
	urls := remote.Config().URLs
	if len(urls) == 0 {
		return "", ErrNoOrigin
	}
	return urls[0], nil
}

func (r *Repo) Head() (string, error) {
	ref, err := r.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return "", ErrNoCommit
	}
	if err != nil {
		return "", fmt.Errorf("read HEAD: %w", err)
	}
	return ref.Hash().String(), nil
}
