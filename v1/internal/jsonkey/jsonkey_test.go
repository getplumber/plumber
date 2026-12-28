package jsonkey

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

type inner struct {
	Shared string `json:"shared"`
}

type sample struct {
	inner

	Named   inner  `json:"named,omitzero"`
	Plain   string `json:",omitempty"`
	Skipped string `json:"-"`
	hidden  string
}

func TestFields(t *testing.T) {
	t.Parallel()
	_ = sample{}.hidden
	type want struct {
		keys    []string
		indexes [][]int
	}
	tests := []struct {
		name  string
		typ   reflect.Type
		limit int
		want  want
	}{
		{
			name:  "embedded, named, untagged, skipped and unexported fields",
			typ:   reflect.TypeFor[sample](),
			limit: -1,
			want:  want{keys: []string{"shared", "named", "Plain"}, indexes: [][]int{{0, 0}, {1}, {2}}},
		},
		{name: "stops when asked", typ: reflect.TypeFor[sample](), limit: 1, want: want{keys: []string{"shared"}, indexes: [][]int{{0, 0}}}},
		{name: "stops inside an embedded struct", typ: reflect.TypeFor[struct{ inner }](), limit: 1, want: want{keys: []string{"shared"}, indexes: [][]int{{0, 0}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			for key, f := range Fields(tt.typ) {
				got.keys = append(got.keys, key)
				got.indexes = append(got.indexes, f.Index)
				if len(got.keys) == tt.limit {
					break
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestJoin(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		prefix string
		key    string
		want   string
	}{
		{name: "top level", key: "github", want: "github"},
		{name: "nested", prefix: "github.workflow.container", key: "enabled", want: "github.workflow.container.enabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Join(tt.prefix, tt.key))
		})
	}
}
