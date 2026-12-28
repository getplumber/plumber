package model

type ConfigFacts struct {
	Path string
}

type ToolFacts struct {
	Line     int
	Unquoted bool
	Options  []Option
}

type SettingsFacts struct {
	LockfileLine int
}

type LockfileFacts struct {
	Path                string
	LockfileVersionLine int
}

type LockfileToolFacts struct {
	Line int
}

type PlatformFacts struct {
	Line            int
	ProvenanceKinds []string
}

type CondaPackageFacts struct {
	Line int
}

type ToolVersionsFacts struct {
	Path string
}
