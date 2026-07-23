# Go SDK release runbook

The Go SDK is distributed as a normal Go module. A signed semver tag is the immutable release artifact; no package-registry upload is required.

## Release contract

- Release tags use semver, for example `v0.2.2` or `v0.2.3-rc.1`.
- The tag must be an annotated, GPG-signed tag made by `Medh Mesh <maintainer@trustplane.dev>` with fingerprint `6F46FDF8F73DDBAAAF5DEBA1FAB81A8805C362CA`.
- The tag must target the exact current `main` commit. Never move, overwrite, or reuse a release tag.
- The GitHub workflow verifies the tag against `.github/release-signing-key.asc`, runs the release validation, performs a clean external import, and creates a draft GitHub Release.

## Release procedure

1. Merge the reviewed SDK change to `main` after its required checks pass.
2. Check out the current `main` and make the signed tag:

   ```sh
   git tag -s v0.2.2 -m "TrustPlane Auth Go SDK v0.2.2"
   git tag -v v0.2.2
   git push origin v0.2.2
   ```

3. Dispatch `.github/workflows/release.yml` from `main` with `version=v0.2.2`.
4. Confirm its external `go get` smoke succeeds, then review and publish the generated draft GitHub Release.

If a signed tag resolves but the workflow fails, keep the tag immutable and ship any correction under a new version.

## Documentation

Update public installation documentation only after the signed tag resolves through normal Go module tooling.
