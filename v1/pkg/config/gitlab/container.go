package gitlab

import (
	"slices"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type Container struct {
	control.Toggle

	ForbiddenTags     ForbiddenTags              `json:"forbidden_tags"`
	AuthorizedSources ContainerAuthorizedSources `json:"authorized_sources"`
}

type ForbiddenTags struct {
	control.Toggle

	Tags []string `json:"tags,omitzero"`

	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	ExemptImages []string `json:"exempt_images,omitzero"`
}

type ContainerAuthorizedSources struct {
	control.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`

	TrustDockerHubOfficialImages bool `json:"trust_docker_hub_official_images"`

	IncludePlumberDefaults bool `json:"include_plumber_defaults"`
}

func (s ContainerAuthorizedSources) WithDefaults() ContainerAuthorizedSources {
	if s.IncludePlumberDefaults {
		s.TrustedURLs = slices.Concat(defaultContainer().AuthorizedSources.TrustedURLs, s.TrustedURLs)
		slices.Sort(s.TrustedURLs)
		s.TrustedURLs = slices.Compact(s.TrustedURLs)
	}
	return s
}

func defaultContainer() Container {
	return Container{
		Enabled: true,
		ForbiddenTags: ForbiddenTags{
			Enabled: true,
			Tags: []string{
				"latest",
				"dev",
				"development",
				"staging",
				"main",
				"master",
			},
			MustBePinnedByDigest: true,
		},
		AuthorizedSources: ContainerAuthorizedSources{
			Enabled:                true,
			IncludePlumberDefaults: true,
			TrustedURLs: []string{
				"docker.io/library/*",
				"docker.io/docker:*",
				"docker.io/getplumber/plumber:*",
				"docker.io/getplumber/plumber@sha256:*",
				"getplumber/plumber:*",
				"$CI_REGISTRY_IMAGE:*",
				"$CI_REGISTRY_IMAGE/*",
				"$CI_REGISTRY/*",
				"${CI_REGISTRY}/*",
				"${CI_REGISTRY_IMAGE}:*",
				"${CI_REGISTRY_IMAGE}/*",
				"${CI_DEPENDENCY_PROXY_DIRECT_GROUP_IMAGE_PREFIX}/*",
				"registry.gitlab.com/security-products/*",
				"registry.gitlab.com/gitlab-org/*",
				"registry.gitlab.com/pipeline-components/*",
				"docker.io/node:*",
				"docker.io/python:*",
				"docker.io/golang:*",
				"docker.io/rust:*",
				"docker.io/alpine:*",
				"docker.io/ubuntu:*",
				"docker.io/debian:*",
				"docker.io/curlimages/*",
				"docker.io/alpine/*",
				"docker.io/golangci/*",
				"docker.io/koalaman/*",
				"docker.io/hadolint/*",
				"docker.io/semgrep/*",
				"docker.io/sonarsource/*",
				"docker.io/aquasec/*",
				"docker.io/cypress/*",
				"docker.io/gittools/*",
				"docker.io/renovate/*",
				"docker.io/gitlab/*",
				"docker.io/lycheeverse/*",
				"docker.io/hugomods/*",
				"docker.io/fsfe/*",
				"docker.io/hashicorp/*",
				"docker.io/cimg/*",
				"docker.io/circleci/*",
				"docker.io/amazon/*",
				"docker.io/google/*",
				"docker.io/nvidia/*",
				"docker.io/bitnami/*",
				"docker.io/intel/*",
				"docker.io/rocm/*",
				"docker.io/redhat/*",
				"docker.io/opensuse/*",
				"docker.io/gentoo/*",
				"docker.io/nixos/*",
				"docker.io/rustlang/*",
				"docker.io/amd64/*",
				"docker.io/arm32v6/*",
				"docker.io/arm32v7/*",
				"docker.io/arm64v8/*",
				"docker.io/i386/*",
				"docker.io/ppc64le/*",
				"docker.io/riscv64/*",
				"docker.io/s390x/*",
				"docker.io/continuumio/*",
				"docker.io/oven/*",
				"docker.io/snapcore/*",
				"docker.io/bufbuild/*",
				"docker.io/getsentry/*",
				"docker.io/zricethezav/*",
				"docker.io/pandoc/*",
				"docker.io/bats/*",
				"docker.io/davidanson/*",
				"docker.io/jdkato/*",
				"mcr.microsoft.com/*",
				"quay.io/buildah/*",
				"quay.io/podman/*",
				"quay.io/containers/*",
				"quay.io/centos/*",
				"quay.io/pypa/*",
				"quay.io/gnome_infrastructure/*",
				"ghcr.io/astral-sh/*",
				"ghcr.io/renovatebot/*",
				"ghcr.io/containerbase/*",
				"ghcr.io/canonical/*",
				"ghcr.io/graalvm/*",
				"ghcr.io/terraform-linters/*",
				"ghcr.io/prefix-dev/*",
				"ghcr.io/cirruslabs/*",
				"ghcr.io/streetsidesoftware/*",
				"ghcr.io/igorshubovych/*",
				"ghcr.io/tcort/*",
				"gcr.io/kaniko-project/*",
				"gcr.io/go-containerregistry/*",
				"gcr.io/google.com/cloudsdktool/*",
				"gcr.io/oss-fuzz-base/*",
				"nvcr.io/nvidia/*",
				"registry.suse.com/*",
				"registry.fedoraproject.org/*",
				"registry.hub.docker.com/library/*",
				"library/*",
				"redhat/*",
				"opensuse/*",
			},
			TrustDockerHubOfficialImages: true,
		},
	}
}

func container() control.Control {
	return control.Container(
		control.Issue{
			Code:        "ISSUE-101",
			Setting:     "authorized_sources",
			Severity:    control.SeverityHigh,
			Title:       "Untrusted image source",
			Description: "A container image is pulled from a registry that is not listed in the authorized sources. Using untrusted registries increases supply chain attack risk.",
			Remediation: "Use images from an authorized registry configured in .plumber.yaml under gitlab.container.authorized_sources.trusted_urls, or add the registry to the authorized list.",
			Role:        control.RoleHygiene,
		},
	)
}
