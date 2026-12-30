package control

type Toggle struct {
	Enabled bool `json:"enabled"`
}

func (t Toggle) IsEnabled() bool {
	return t.Enabled
}
