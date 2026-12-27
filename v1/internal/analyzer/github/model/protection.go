package model

type Branch struct {
	Name          string           `json:"name"`
	RefUpdateRule *RefUpdateRule   `json:"refUpdateRule"`
	Rules         []RepositoryRule `json:"rules"`
}

type RefUpdateRule struct {
	AllowsForcePushes        bool `json:"allowsForcePushes"`
	RequiresCodeOwnerReviews bool `json:"requiresCodeOwnerReviews"`
}

type RepositoryRule struct {
	Type       string         `json:"type"`
	Parameters RuleParameters `json:"parameters"`
}

type RuleParameters struct {
	RequireCodeOwnerReview bool `json:"requireCodeOwnerReview"`
}

type Ruleset struct {
	Enforcement string            `json:"enforcement"`
	Conditions  RulesetConditions `json:"conditions"`
	Rules       []RepositoryRule  `json:"rules"`
}

type RulesetConditions struct {
	RefName *NameCondition `json:"refName"`
}

type NameCondition struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}
