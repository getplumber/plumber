package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Container holds the container controls.
type Container struct {
	ImageMustNotUseForbiddenTags       *ImageMustNotUseForbiddenTags       `json:"image_must_not_use_forbidden_tags,omitzero"`
	ImageMustComeFromAuthorizedSources *ImageMustComeFromAuthorizedSources `json:"image_must_come_from_authorized_sources,omitzero"`
}

// ImageMustNotUseForbiddenTags is the configuration of the control
// container.image_must_not_use_forbidden_tags. Flags container images
// referenced by mutable or forbidden tags (such as latest) and, when
// configured, requires images to be pinned by digest.
type ImageMustNotUseForbiddenTags struct {
	control.Toggle

	// List of forbidden tags, such as latest or dev.
	Tags []string `json:"tags,omitzero"`

	// When true, all images must use immutable digest references, taking
	// precedence over the forbidden tags list.
	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	// Images exempt from both the forbidden-tag and the digest checks while
	// they use one of the forbidden tags, matched on registry/name without tag
	// or digest (glob patterns as in trusted_urls).
	ExemptImages []string `json:"exempt_images,omitzero"`
}

// ImageMustComeFromAuthorizedSources is the configuration of the control
// container.image_must_come_from_authorized_sources. Verifies that container
// images referenced in the pipeline are pulled only from an authorized
// registry.
type ImageMustComeFromAuthorizedSources struct {
	control.Toggle

	// List of trusted registry URLs or patterns; supports wildcards.
	TrustedURLs []string `json:"trusted_urls,omitzero"`

	// Trusts official Docker Hub images, such as nginx or alpine.
	TrustDockerHubOfficialImages bool `json:"trust_docker_hub_official_images"`

	// In overlay mode, unions Plumber's curated default trusted list with
	// trusted_urls; set false to trust only the listed entries; ignored in
	// legacy mode.
	IncludePlumberDefaults bool `json:"include_plumber_defaults"`
}

// defaultContainer returns the container controls of the built-in default.
func defaultContainer() Container {
	return Container{
		ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
			Toggle: control.Toggle{Enabled: true},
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
		ImageMustComeFromAuthorizedSources: &ImageMustComeFromAuthorizedSources{
			Toggle:                 control.Toggle{Enabled: true},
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
