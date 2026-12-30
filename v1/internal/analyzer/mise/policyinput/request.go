package policyinput

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type Request struct {
	Name     string `json:"name"`
	Request  string `json:"request"`
	Unquoted bool   `json:"unquoted"`
	Line     int    `json:"line"`
}

func RequestOf(t model.Tool) Request {
	return Request{Name: t.Name, Request: t.Request(), Unquoted: t.Plumber.Unquoted, Line: t.Plumber.Line}
}
