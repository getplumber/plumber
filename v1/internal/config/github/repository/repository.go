package repository

type Repository struct {
	Protection Protection `json:"protection"`
}

func Default() Repository {
	return Repository{
		Protection: defaultProtection(),
	}
}
