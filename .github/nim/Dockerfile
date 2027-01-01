# The one place that says which Nim this project's CI jobs use (constant-time.yml, coverage.yml):
# the image of zystem/nim-pkg, by digest. Renovate updates the tag and the digest here.
# Valgrind and its headers (valgrind-dev: without it TIMECOP sees nothing and fails) are for the TIMECOP job, python3 for tools/coverage.py and the dudect wrapper.
FROM ghcr.io/zystem/nim:2.4.4-alpine@sha256:684b8d15fa41f6ddc6430756040c11aea6c7fb173f3eb580d28179b6e7d47a4f
RUN apk add --no-cache valgrind valgrind-dev python3
