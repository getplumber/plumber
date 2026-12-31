package model

type ConfigFacts struct {
	Path         string
	ProjectFiles []string
	DefaultImage *Image
	HiddenJobs   []Job
	Problems     []Problem
	Unread       *Problem
}

type JobFacts struct {
	File                string
	Line                int
	Origin              string
	Include             string
	Project             string
	InInclude           bool
	Overrides           []string
	Trigger             bool
	Unresolved          bool
	InheritDefaultImage bool
	InheritedImage      *Image
	GlobalVariables     Inheritance
	UnresolvedTags      bool
	Keywords            []string
	Scripts             []Script
	Functions           []Function
	Reports             []string
	Matrix              []map[string]string
	RuleWhens           []Keyword
	OwnRules            bool
}

type Inheritance struct {
	Partial bool
	Names   map[string]bool
}

func (i Inheritance) Includes(name string) bool {
	return !i.Partial || i.Names[name]
}

type ImageFacts struct {
	File string
	Line int
}

type CacheFacts struct {
	File   string
	Line   int
	Name   string
	Stored bool
}

type VariableFacts struct {
	File      string
	Line      int
	Unlocated bool
}

type RefFacts struct {
	Branch bool
	Tag    bool
	Latest string
}

type IncludeEntryFacts struct {
	RefFacts

	Kind  string
	Path  string
	Names []string
	File  string
	Line  int
}

type ResolvedIncludeFacts struct {
	RefFacts

	ReportedFile string
	InProject    bool
	Origin       Origin
	Data         []byte
	Err          error
}

type RuleFacts struct {
	File    string
	Line    int
	Partial bool
}
