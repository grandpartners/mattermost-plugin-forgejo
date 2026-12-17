# Server follow-ups from the React 19 review

## P1 · Preserve Forgejo conversation locks in issue search

Reproduced on December 16, 2026 with the production plugin installed on Mattermost Team Edition 12.2.0, connected to Forgejo 13.0.3. This blocks acceptance of the locked-issue part of T16.

1. Create an issue with a unique title. As a repository owner, lock its conversation in Forgejo.
2. Confirm the same issue number and `is_locked: true` in Forgejo's `GET /api/v1/repos/{owner}/{repo}/issues/{number}`.
3. Search for the title in **Attach to Forgejo Issue**. Inspect the matching repository and issue number in the plugin's `GET /plugins/forgejo/api/v1/searchissues?term=...` response.
4. The locked fixture `ada/webapp#2` was returned without either `locked` or `is_locked`. The option had `aria-disabled="false"`. The plugin's `/issue` endpoint also omitted the lock status. No comment was sent to that issue.

`server/plugin/api.go` drops the Forgejo field while decoding `FIssue` and constructing `github.Issue` in `newGithubIssue`. Map `is_locked` to `locked`, test decoding and serialization with locked and unlocked fixtures, and repeat the check below against a running plugin. Confirm mouse and keyboard cannot select the locked option and an unlocked option can still be attached.

Run the read-only contract check from `e2e/playwright` with `PW_BASE_URL` set to the Mattermost site URL, `MM_TOKEN` supplied by the environment for a connected test user, `LOCKED_ISSUE` set to `owner/repo#number` and `SEARCH_TERM` set to part of its title. The command currently fails on the missing flag.

```sh
node check-locked-issue.mjs
```

## Resolved · Server tests and style checks

On December 17, 2026, `make test` passed all 450 Go tests and 28 Jest tests with Go 1.24.6 and Node.js 24.22.3. `make check-style` passed, including both vet runs and `golangci-lint` with zero findings. The server tests now exercise the Forgejo webhook types, username matcher, storage keys and notification formats. `TestGetToken/Valid` also passed independently under `Etc/UTC`, `America/Los_Angeles` and `Asia/Kathmandu`.

## Separate task · Reconcile Go module files

`go mod tidy -diff` exits with status 1 on Go 1.24.6. Its output is identical on `91893a5` and after the test and lint fixes. It removes the unused `github.com/shurcooL/githubv4` and `github.com/shurcooL/graphql` requirements and checksums and adds a final newline to `go.sum`. A separate dependency cleanup should run `go mod tidy`, review the two module files and confirm that `go mod tidy -diff` exits with status 0. The webapp migration leaves those files unchanged.
