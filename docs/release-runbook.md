# Go SDK Release Runbook

This repository uses normal Go module distribution. No package registry is required.

## Version Policy

- Use semver tags such as `v0.1.0-rc.1`.
- Release candidates may use prerelease suffixes.
- Do not overwrite an existing tag.
- Do not overwrite an existing GitHub Release.
- Do not publish or move a floating tag named `latest`.

## Manual Release Path

1. Merge reviewed SDK changes to `main`.
2. Run the full PR validation workflow on `main`.
3. Run a clean external module import smoke test from a temporary directory using the intended module version.
4. Confirm public docs updates are prepared but not published before the verified release exists.
5. Run the manual release workflow from `main` with the explicit version input.
6. Review the draft GitHub Release notes and attached metadata.
7. Publish the GitHub Release only after tag, tests, and external module import verification pass.

## Partial-Failure Recovery

- If tag creation fails before the tag exists, fix the issue and rerun.
- If tag push succeeds but the post-tag external module smoke fails, do not create or publish a release. Inspect whether the tag resolves through normal Go module tooling, keep the tag immutable, and prepare a corrective follow-up tag after review.
- If the tag exists but draft release creation fails, inspect the tag target, create the draft release manually or rerun only after confirming the workflow refuses overwrite safely.
- If a draft release exists but validation was incomplete, delete the draft only after confirming no public release was published.
- If a public release is accidentally published before verification, treat it as an incident and do not overwrite the tag; publish a corrective follow-up only after review.

## Docs Requirement

After a verified release exists, update the TrustPlane Auth docs site with the real module version and installation posture. Do not publish docs that imply availability before the tag resolves through normal Go module tooling.
