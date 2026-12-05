# Building and releasing

The images are built and published by `deploy/publish.sh` on a dedicated build host, never by GitHub Actions and never on
the host that runs the stack. The commands are in [deploy/README.md](../../deploy/README.md#2-build-the-images-yourself);
the full detail (build cache, scan gate, supply-chain policy, pins) is in
[deploy/REFERENCE.md](../../deploy/REFERENCE.md#build--publish).

## Tags

| Tag | Meaning |
|---|---|
| `v<base>-bd.<N>-rc.<M>` | a release candidate: a test build. Never moves `:latest` |
| `v<base>-bd.<N>` | a release, tagged on the commit of a candidate that passed testing. Moves `:latest` |

A published tag is never moved or rebuilt. A build that fails the scan gate pushes nothing; the fix goes into the next
candidate.

## From change to release

1. Work on a branch and open a pull request. Run the tests that cover the change
   ([Testing](testing.md)); the full unit suite runs before a candidate is cut.
2. Merge to `main`.
3. Tag `main` as the next candidate and build it with `publish.sh`. The build checks each image carries the commit
   being shipped, and blocks the push on any fixable critical or high finding (Trivy, Grype, `npm audit`).
4. Deploy the candidate and test it with live scans of targets you are authorised to test.
5. **A release takes no new fixes.** Anything found goes into the next candidate; the release is tagged on a candidate
   that passed as it was.

## Writing or changing a module

See [CONTRIBUTING.md](../../CONTRIBUTING.md). In short: every module declares its module type; a module that needs a
key must have a key test (`testApiKey`); every module must say in the scan log when it could not check something, and
must have unit tests that do not touch the network.
