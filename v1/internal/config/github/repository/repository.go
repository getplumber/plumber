// Package repository holds the github.repository settings and their defaults.
package repository

type Repository struct {
	Protection Protection `json:"protection"`
}

func Default() Repository {
	return Repository{
		Protection: defaultProtection(),
	}
}
