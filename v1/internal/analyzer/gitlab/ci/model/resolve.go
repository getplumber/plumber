package model

import "fmt"

func Resolve(main Source, includes []Source, merged []byte) (*Config, error) {
	located, err := Build(main, includes)
	if err != nil {
		return nil, err
	}
	c, err := Build(Source{File: main.File, Data: merged}, nil)
	if err != nil {
		return nil, fmt.Errorf("the resolved pipeline: %w", err)
	}
	at := map[string]Job{}
	for _, j := range located.Jobs {
		at[j.Name] = j
	}
	for i, j := range c.Jobs {
		l := at[j.Name]
		c.Jobs[i].File, c.Jobs[i].Line = l.File, l.Line
		if j.Image != nil {
			j.Image.File, j.Image.Line = "", 0
			if l.Image != nil {
				j.Image.File, j.Image.Line = l.Image.File, l.Image.Line
			}
		}
	}
	if c.Default != nil {
		c.Default.File, c.Default.Line = "", 0
		if located.Default != nil {
			c.Default.File, c.Default.Line = located.Default.File, located.Default.Line
		}
	}
	c.Problems = located.Problems
	return c, nil
}
