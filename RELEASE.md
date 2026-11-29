# Release checklist

## API and documentation

- Verify the 11 business operations and all three construction entry points
  against the public contract.
- Check optional-value behavior, time units, error classification, Request IDs,
  concurrency and resource ownership.
- Align the bilingual READMEs, package documentation, configuration template
  and [samples](samples/README.md) with the source.
- Summarize the release capabilities in [CHANGELOG.md](CHANGELOG.md).
- Review the license and applicable dependency notices.

## Verification

- Pass every [CI](.github/workflows/ci.yml) job and the checks in
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Pass the PAM default transport security gate. Separately verify credential
  provider and injected HTTP transports against their security requirements;
  see [SECURITY.md](SECURITY.md).
- Verify the Go compatibility floor, supported toolchains, race checks, SDK
  coverage, lint, vulnerability scan and module checksums.
- Build all examples and run the offline sample workflow tests.
- Execute the applicable cross-language contract and real-service acceptance
  suites. Record source and dependency versions, skipped or blocked cases and
  test-resource cleanup. Local unit tests do not substitute for service
  acceptance.
- Scan release contents for secrets and review dependency licenses.
- Verify private vulnerability reporting from an external reporter account,
  or publish a confirmed alternative private contact.

## Publication

1. Select the release version and review its exact source revision.
2. Confirm the public repository, dependency versions and module paths are
   available without private credentials.
3. In a clean public checkout, create an annotated tag on the reviewed public
   `main` commit. Replace both placeholders below; do not move an existing tag.

   ```sh
   version='<release-version>'
   revision='<reviewed-public-commit-sha>'
   git fetch origin main --tags
   git merge-base --is-ancestor "$revision" origin/main
   git tag -a "$version" "$revision" -m "$version"
   git -c push.followTags=false push https://github.com/cloud-idaas/idaas-go-pam-client-sdk.git "refs/tags/$version:refs/tags/$version"
   ```

4. Confirm every CI job passed for the selected SHA. If that exact revision has
   no completed run, dispatch [CI](.github/workflows/ci.yml) against the tag and
   wait for all jobs. In GitHub Releases,
   create a release from the existing tag, summarize its user-visible changes,
   and mark prerelease versions accordingly. This library is distributed through
   its Go module tag; a compiled SDK binary is not required.
5. Verify the actual version with a fresh consumer and module cache:

   ```sh
   consumer_dir=$(mktemp -d)
   (
     cd "$consumer_dir"
     export GOWORK=off GOMODCACHE="$consumer_dir/modcache"
     export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
     export GOPRIVATE= GONOPROXY= GONOSUMDB=
     go mod init example.com/pam-release-check
     go get "github.com/cloud-idaas/idaas-go-pam-client-sdk@$version"
     printf 'package main\nimport _ "github.com/cloud-idaas/idaas-go-pam-client-sdk"\nfunc main() {}\n' > main.go
     go mod verify
     go build ./...
     go list -m github.com/cloud-idaas/idaas-go-pam-client-sdk github.com/cloud-idaas/idaas-go-core-sdk
   )
   ```

   Confirm the selected PAM version and required Core version are reported,
   with no local `replace` directives. Download/compilation checks do not
   substitute for real-service acceptance.

The CI consumer uses a temporary local binding to verify package consumption;
it does not prove that a published version can be downloaded. The CI workflow
performs validation and does not automatically create tags or GitHub releases.
