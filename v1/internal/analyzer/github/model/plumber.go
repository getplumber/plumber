package model

import "github.com/getplumber/plumber/v1/internal/yamldoc"

type File struct {
	Path      string
	Reference Reference
	Chain     []string
	Problems  []yamldoc.Problem
	Copied    yamldoc.Copies

	over int
}

type JobFacts struct {
	Line     int
	UsesLine int
}

type EventFacts struct {
	Line int
}

type StepFacts struct {
	Line          int
	LinesBefore   int
	RunsBeside    int
	Canceled      bool
	DefaultFolder string
}

func (f StepFacts) FirstLine() int {
	return f.Line - f.LinesBefore
}

type ContainerFacts struct {
	Line     int
	Resolved []string
}

type RunsFacts struct {
	ImageLine int
}

type RunsOnFacts struct {
	OneText      bool
	Combinations []map[string]string
}
