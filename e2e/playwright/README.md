# Forgejo Playwright tests

Run these tests against a disposable Mattermost 12.2.0 instance. The suite clears the Forgejo plugin KV store, uploads and enables the test archive, changes plugin configuration and removes bot messages. Never point it at production.

The tests use the published Mattermost Playwright library and the checked-in npm lock file. They run a local OAuth server with Forgejo API fixtures for command tests. No personal token or sibling Mattermost checkout is required.

Use Node from `.nvmrc` and Go from `go.mod`. Start Mattermost with plugin uploads enabled and a system administrator. The database must be `mattermost_test` on local PostgreSQL port 5432 with the test credentials in `support/kv.ts`. Set `PW_ADMIN_USERNAME`, `PW_ADMIN_PASSWORD` and `PW_ADMIN_EMAIL` if the admin differs from the workflow defaults.

From the plugin root, set the test URL to an address reachable by both the browser and Mattermost. For a local native Mattermost server, run the following commands.

```sh
export MM_SERVICESETTINGS_SITEURL=http://localhost:8065
export PW_BASE_URL="$MM_SERVICESETTINGS_SITEURL"
export PLUGIN_E2E_MOCK_OAUTH_SERVER_URL=http://localhost:8080
E2E_TESTING=true make dist
cd e2e/playwright
./setup-environment
npm run tsc
npm run lint
npm run test-ci
npm run show-report
```

The test archive contains a test OAuth endpoint. Build production separately with `PLUGIN_E2E_MOCK_OAUTH_SERVER_URL` and `E2E_TESTING` unset. Keep a copy of any production archive outside `dist/` before running the suite.

The [locked issue contract check](../../docs/mattermost-12.2/server-follow-ups.md) requires an installed production plugin connected to a real Forgejo server. Run it separately from the command tests.
