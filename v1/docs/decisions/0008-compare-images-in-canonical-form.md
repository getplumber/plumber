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

`trusted_urls` patterns (`GL-CI-IMAGE-1`) are matched as the old CLI matched them, against registry/name:tag
with no `library` added: `alpine` is `docker.io/alpine:latest` and `index.docker.io/acme/app` is
`docker.io/acme/app:latest`. The default patterns, such as `docker.io/node:*`, are written for that form.
