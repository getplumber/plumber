package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProjectGroup(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		project *Project
		want    string
	}{
		{name: "the first folder, in lower case", project: &Project{Path: "Acme/Team/app"}, want: "acme"},
		{name: "no path", project: &Project{}},
		{name: "no project"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.project.Group())
		})
	}
}
