# Inherited Defguard workflows (disabled)

GitHub only runs workflows in `.github/workflows/`. The files here came with the Defguard
fork and are kept for reference only: they need Defguard's self-hosted or AWS CodeBuild
runners, its package repositories, deployment environments or secrets, so on this repository
their jobs would wait for a runner forever (tag pushes, releases and nightly schedules would
queue them).

The active workflow is `container-image.yml` (builds and publishes `ghcr.io/sajjad-alaa/xguard-gateway`).

To bring one back, port it to GitHub-hosted runners (`ubuntu-24.04`, `ubuntu-24.04-arm`),
replace Defguard-only steps and secrets, and move it to `.github/workflows/`.
