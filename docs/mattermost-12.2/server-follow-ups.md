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

## Separate task · Restore compilation of server tests

`go test ./server/plugin -run '^$'` fails before running tests. `template_test.go` lines 1475 and 1479 refer to the missing `gitHubUsernameRegex`. `webhook_test.go` lines 82, 259 and 1394 pass GitHub fixture types where the current handlers expect `*FPushEvent`, `*FIssueCommentEvent` and `string`. Update those fixtures and assertions in a separate server change. Verify compilation and run the full server test suite without excluding tests.
