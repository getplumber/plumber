# METADATA
# title: Container images must come from authorized sources
# description: |
#   The image of each job must match a trusted_urls pattern, or be an official
#   Docker Hub image when trust_docker_hub_official_images is on.
package gitlab.ci.container.authorized_sources

import data.lib.images

# METADATA
# title: Untrusted image source
# entrypoint: true
# description: The image of a job comes from a source the configuration doesn't trust (ISSUE-101).
deny := images.untrusted(data.gitlab.ci.container.images, input.config)
