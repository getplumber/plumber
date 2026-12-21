package model

type Document struct {
	CI          *Config           `json:"ci"`
	Project     *Project          `json:"project,omitempty"`
	Environment map[string]string `json:"-"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, p := range d.CI.Problems {
		out = append(out, p.String())
	}
	return out
}
