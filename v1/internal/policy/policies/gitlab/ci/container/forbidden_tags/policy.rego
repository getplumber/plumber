# METADATA
# title: Container images must not use forbidden tags
# description: |
#   The image of each job must not use a forbidden tag, and must be pinned by
#   digest when the configuration asks for it.
package gitlab.ci.container.forbidden_tags

import data.lib.images

# METADATA
# title: Forbidden tag or missing digest
# entrypoint: true
# description: The image of a job is on a forbidden tag (ISSUE-102) or has no digest (ISSUE-103).
deny := images.findings(data.gitlab.ci.container.images, input.config)
