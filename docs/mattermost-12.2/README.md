# Forgejo webapp verification on Mattermost 12.2.0

## T14 retest after review of c41ec50

On December 16, 2026, three new form tests reproduced the regression on `c41ec50`. Only `team` submitted `team/app`. Both `TEAM` and `Other, TEAM` submitted `team/docs`. With case-insensitive owner matching, all 28 Jest tests passed.

Installed the patched production archive `forgejo-0.0.0+c41ec50.tar.gz` (SHA-256 `438a6c5c59d83bd9c5659eab03772bc7801c58301de65a71d53c007341451251`) on Mattermost Team Edition 12.2.0 with Forgejo 13.0.3 and OAuth. The archive name reflects the checkout before committing the fix. The installed `main.js` matched the build byte for byte.

After running `/forgejo default-repo set team/app` in the test channel, we opened **Create Forgejo Issue** from the same message in Chromium 141 for each setting. The server returned `team/docs` first and `team/app` second every time. Without manual repository selection, all three POSTs sent `team/app`. The Forgejo API confirmed issues `team/app#1`, `#2` and `#3` for `team`, `TEAM` and `Other, TEAM` respectively, and zero issues in `team/docs`. No uncaught browser exceptions occurred.

![Channel default selected for Other, TEAM](channel-default.png)

## Retest after review of cb45165

On December 16, 2026, the revised production archive was installed and enabled on an isolated Mattermost Team Edition 12.2.0 server (build 48249632333) with PostgreSQL 17, Forgejo 13.0.3, OAuth and Chromium 141. `make dist` named the archive `forgejo-0.0.0+cb45165.tar.gz` from the checkout before committing the fixes. Its SHA-256 was `8cb45ee208bd8ab4626ca1022604135615120b19ae3ec8f64da0167f1c796a57`. After testing the debug webapp in place, the production archive was reinstalled, the OAuth connection remained active, and the installed `main.js` matched the production build byte for byte.

| Check | Result |
| --- | --- |
| Real writes | The message menu opened both dialogs without React #284. Created private issue `ada/webapp#3` with the original description, two labels, one assignee and a milestone. Verified the issue and attached comment through the Forgejo API. Slash commands with and without a title created `#5` and `#4`. |
| Channel selection | With Town Square open, executed the command in Off-Topic. The repository request used the Off-Topic channel ID. |
| In-flight requests | For each operation Playwright held the first POST, cancelled and reopened the same post, filled the form and attempted submission. Only one POST was observed. After it settled, a manual submission was possible. HTTP 422 displayed exactly `Permission denied`. |
| Loading errors | Injected a single HTTP 503 for each of `/organizations` and `/repos_by_org`. Retry loaded the repository and retained the draft. |
| Private preview | Disconnected while a private issue preview was visible. It disappeared. Reconnected through OAuth and returned `null` for `/issue` in the browser. The old title stayed hidden. Reload with a real response restored the preview. No uncaught page exceptions occurred during the retest. |
| Locked issue | **Open P1**. Forgejo returned `is_locked: true` for `ada/webapp#2`, but `/searchissues` omitted the flag. Chromium showed the option with `aria-disabled="false"`. The [contract check and independent server test failures](server-follow-ups.md) are recorded separately. T16 is only partially satisfied. |

From a clean webapp install, `make apply`, `npm ci`, lint, TypeScript, 25 Jest tests, debug, production and `make dist` passed. Webpack reported three size warnings. Recursive inspection of 905 unique module identifiers found host React, React DOM and JSX runtime externals and no bundled copy of those packages.

On a separate Mattermost 12.2.0 instance, all 16 Playwright command and authentication tests passed using the local OAuth and API fixtures. Both workflow files passed `actionlint`. No remote GitHub Actions run was available from the checkout.

![Creating an issue on the production retest server](create-retest.png)

![Attaching a message to issue 3 on the production retest server](attach-retest.png)

## Original migration verification

On December 16, 2026, the production archive was uploaded through the Mattermost plugin API and enabled on an isolated Mattermost Team Edition 12.2.0 server (build 48249632333). The test used PostgreSQL 17, Forgejo 13.0.3, OAuth and Chromium 141 through Playwright. The accounts, repositories and messages in the screenshots are local test fixtures.

### Build and regression checks

- Started without `webapp/node_modules` or build output. `make apply`, `npm ci`, `npm run lint`, `npm run check-types`, `npm run test-ci`, `npm run debug`, `npm run build` and `make dist` all passed with Node.js 24.22.3 and npm 11.19.1.
- All 16 Jest tests in three suites passed. The DOM tests group scenarios T01–T19 and use the plugin reducer, real selectors, React Bootstrap dialogs and a mocked API client.
- As a negative control, a separate build restored only the two string refs. Both opening tests failed with React's invalid-ref error. Serving this control bundle to Chromium on the same server reproduced minified error #284 and zero dialogs for each menu action. All positive browser checks used installed plugin bundles.
- Webpack production stats contained 905 unique module identifiers, including host externals `React`, `ReactDOM`, `ReactJSXRuntime`, `ReactRedux`, `Redux`, `ReactBootstrap` and `PropTypes`. Traversing nested modules found zero paths under `node_modules/react/` or `node_modules/react-dom/`. Webpack reported three size and performance warnings. Reproduce the stats with `npx webpack --mode production --profile --json=/tmp/forgejo-stats.json` from `webapp/`.
- The tested production tarball `forgejo-0.0.0+58d5807.tar.gz` had SHA-256 `ccc8217dee63a39919a01b549608444959a527c0845d460e96309e5d28c51bd5`. The version comes from the checkout used to run `make dist` and changes with the Git revision.

### Browser results

| Check | Observed result |
| --- | --- |
| Upgrade and initialization | Installed debug and production packages in place with the same OAuth connection. Debug loaded with the server's default script policy. Reloading restored the plugin UI. |
| Message and thread | Created `ada/webapp#5` from a root post with its description, two labels, one assignee and the December milestone. Created `#8` from a reply. Verified the results through the Forgejo API and the Mattermost thread. |
| Slash commands | `/forgejo issue create` opened an empty title field. `/forgejo issue create Check server notifications` prefilled the title. Both submissions created real issues (`#6` and `#7`). |
| Attach | Searched for an issue, selected `#5`, submitted the read-only message and verified the new comment through the Forgejo API. |
| Permissions | Tested one organization and multiple organizations. The channel default selected `ada/webapp`. Switching to `manuals/guides` with `push` false hid attributes and cleared a previously selected label. The issue was created successfully. |
| Failure and retry | For each form, Playwright returned a delayed HTTP 422 on the first POST. A second submit during that delay did not send another request. The error remained visible until manual retry, which reached the real API and succeeded. |
| Other UI | Checked light and Onyx themes, menu placement, user attributes, sidebar buttons, assignments, pull requests and Markdown link previews. In an 878-pixel viewport, the assignments list scrolled 300 pixels and the list of ten open pull requests scrolled 176 pixels to its end. The preview link had `rel="noopener noreferrer"`. |
| Connection | Both message actions disappeared after disconnect, returned after OAuth and remained after reloading. |

No uncaught browser exceptions or React errors occurred in the corrected builds. The Team Edition host returned HTTP 403 for its own `/api/v4/trial-license/prev` request. The two HTTP 422 responses were deliberately injected for the retry checks.

### Screenshots from the installed production plugin

![Create Forgejo Issue with multiple labels, an assignee and a milestone](create.png)

![Attach to Forgejo Issue with the selected issue and original message](attach.png)

![Milestone menu in the Onyx theme](dark.png)
