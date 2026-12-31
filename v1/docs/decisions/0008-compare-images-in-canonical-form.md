# Compare images in canonical form

`debian`, `docker.io/debian` and `docker.io/library/debian` are the same image, so `exempt_images` entries and image
names are both brought to the longest form before they are compared. Docker Hub's other hosts fold to `docker.io`. The
first segment of a name is a registry when it has a dot or a port, or is `localhost`. An image whose variables can't be
resolved isn't compared. A pattern whose first segment is a glob already covers several hosts, so it is matched as
written.

`exempt_images` lifts both checks, the forbidden tag and the missing digest, and only for an image that
is on a forbidden tag.

An image with neither tag nor digest counts as `latest`, the tag Docker pulls, on both providers. On
GitLab the old CLI did the same, so `image: node` raises `GL-CI-IMAGE-2`.

`trusted_urls` patterns (`GL-CI-IMAGE-1`) are matched against registry/name:tag. An image and a pattern get their
registry the same way: `alpine` is `docker.io/alpine:latest`, `index.docker.io/acme/app` is `docker.io/acme/app:latest`,
and `myorg/*` also matches as `docker.io/myorg/*`. The old CLI added the registry to the image only, so such a pattern
never matched. The pattern is matched as written too, because `*/acme/tool:*` or `registry.example.com*` can already
cover a registry.

No `library` is added there: `docker.io/library/*` in the default list would then trust every official image, even with
`trust_docker_hub_official_images` off. That setting covers both forms, `node:22` and `docker.io/library/node:22`.

A default pattern that starts with `$`, such as `$CI_REGISTRY_IMAGE:*`, matches nothing by itself: an image with a
variable that can't be resolved isn't checked.
