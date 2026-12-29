package model

import "strings"

type Repository struct {
	IsArchived     bool `json:"isArchived"`
	StargazerCount int  `json:"stargazerCount"`
}

type GitObject struct {
	Typename string     `json:"__typename,omitempty"`
	OID      string     `json:"oid,omitempty"`
	Target   *GitObject `json:"target,omitempty"`
}

func (o *GitObject) Commit() string {
	for ; o != nil; o = o.Target {
		if o.Target == nil {
			return o.OID
		}
	}
	return ""
}

type GitRef struct {
	Name   string     `json:"name"`
	Target *GitObject `json:"target"`
}

type Release struct {
	Immutable bool `json:"immutable"`
}

type Revision struct {
	Tag     *GitRef    `json:"tag"`
	Branch  *GitRef    `json:"branch"`
	Object  *GitObject `json:"object"`
	Release *Release   `json:"release"`
}

type Categories struct {
	CWEs struct {
		Nodes []struct {
			CWEID string `json:"cweId"`
		} `json:"nodes"`
	} `json:"cwes"`
}

func (c Categories) IDs() []string {
	out := []string{}
	for _, node := range c.CWEs.Nodes {
		out = append(out, node.CWEID)
	}
	return out
}

type SecurityVulnerability struct {
	Advisory struct {
		GhsaID      string `json:"ghsaId"`
		WithdrawnAt string `json:"withdrawnAt"`
	} `json:"advisory"`
	Package struct {
		Name string `json:"name"`
	} `json:"package"`
	VulnerableVersionRange string `json:"vulnerableVersionRange"`
}

func (r Reference) Repository() string {
	return strings.ToLower(r.Owner + "/" + r.Repo)
}

func (r Reference) Revision() string {
	return r.Repository() + "@" + r.Ref
}
