package model

type MemberCounts struct {
	Owner      int `json:"owner"`
	Maintainer int `json:"maintainer"`
	Developer  int `json:"developer"`
	Total      int `json:"total"`
}

type PolicyProject struct {
	ID   int64  `json:"id"`
	Path string `json:"path"`
}

type CacheSettings struct {
	SeparatedCaches bool `json:"ci_separated_caches"`
}
