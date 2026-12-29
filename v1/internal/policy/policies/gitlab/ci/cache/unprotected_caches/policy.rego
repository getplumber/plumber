# METADATA
# title: Protected branches must not share their caches
# description: |
#   GitLab keeps the caches of protected branches apart from the others. A
#   cache with unprotect: true uses the name of the unprotected ones, even
#   when a protected branch restores it. Go gives each job with the caches
#   that keep files. A job that only saves its cache restores nothing.
package gitlab.ci.cache.unprotected_caches

# METADATA
# title: Unprotected cache
# entrypoint: true
# description: A job restores a cache that unprotected branches can write (GL-CI-CACHE-1).
deny contains {
	"code": "GL-CI-CACHE-1",
	"file": cache.file,
	"line": cache.line,
	"job": job.name,
	"refs": [cache.name],
	"message": $"Job `{job.name}` restores the cache `{cache.name}`, which any unprotected branch can write.",
} if {
	some job in input.jobs
	some cache in job.caches
	cache.unprotected
	cache.policy != "push"
}
