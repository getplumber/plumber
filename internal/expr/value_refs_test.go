package expr

import (
	"reflect"
	"testing"
)

func TestValueRefs(t *testing.T) {
	cases := []struct {
		expression string
		want       []string
		complete   bool
	}{
		{"${{ github.sha }}", []string{"github.sha"}, true},
		{"needs.a.outputs.sha || github.sha", []string{"needs.a.outputs.sha", "github.sha"}, true},
		{"github.event_name == 'push' && github.sha || github.head_ref", []string{"github.sha", "github.head_ref"}, true},
		{"github.head_ref && github.sha", []string{"github.sha"}, true},
		{"github.head_ref == github.sha", nil, true},
		{"!github.head_ref", nil, true},
		{"contains(github.head_ref, 'x')", nil, true},
		{"format('refs/pull/{0}/merge', github.event.number)", []string{"github.event.number"}, true},
		{"'main'", nil, true},
		{"", nil, true},
		{"github.event.commits[0].id || github.sha", []string{"github.sha"}, false},
	}
	for _, c := range cases {
		t.Run(c.expression, func(t *testing.T) {
			got, complete := ValueRefs(c.expression)
			if !reflect.DeepEqual(got, c.want) || complete != c.complete {
				t.Errorf("ValueRefs = %v, %v, want %v, %v", got, complete, c.want, c.complete)
			}
		})
	}
}
