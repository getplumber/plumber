package dataflow

import "encoding/json"

type Transforms uint8

const (
	InJSON Transforms = 1 << iota
	InBase64
	Replaced
	OneLine
	RandomlyDelimited
	JSONLiteral
)

var transformNames = []struct {
	transform Transforms
	name      string
}{
	{InJSON, "json"},
	{InBase64, "base64"},
	{Replaced, "replaced"},
	{OneLine, "one_line"},
	{RandomlyDelimited, "randomly_delimited"},
	{JSONLiteral, "json_literal"},
}

func (t Transforms) MarshalJSON() ([]byte, error) {
	names := []string{}
	for _, n := range transformNames {
		if t&n.transform != 0 {
			names = append(names, n.name)
		}
	}
	return json.Marshal(names)
}
