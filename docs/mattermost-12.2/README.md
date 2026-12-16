# Forgejo webapp verification on Mattermost 12.2.0

On December 16, 2026, the production archive was uploaded through the Mattermost plugin API and enabled on an isolated Mattermost Team Edition 12.2.0 server (build 48249632333). The test used PostgreSQL 17, Forgejo 13.0.3, OAuth and Chromium 141 through Playwright. The accounts, repositories and messages in the screenshots are local test fixtures.

## Build and regression checks

- Started without `webapp/node_modules` or build output. `make apply`, `npm ci`, `npm run lint`, `npm run check-types`, `npm run test-ci`, `npm run debug`, `npm run build` and `make dist` all passed with Node.js 24.22.3 and npm 11.19.1.
- All 16 Jest tests in three suites passed. The DOM tests group scenarios T01–T19 and use the plugin reducer, real selectors, React Bootstrap dialogs and a mocked API client.
- As a negative control, a separate build restored only the two string refs. Both opening tests failed with React's invalid-ref error. Serving this control bundle to Chromium on the same server reproduced minified error #284 and zero dialogs for each menu action. All positive browser checks used installed plugin bundles.
- Webpack production stats contained 905 unique module identifiers, including host externals `React`, `ReactDOM`, `ReactJSXRuntime`, `ReactRedux`, `Redux`, `ReactBootstrap` and `PropTypes`. Traversing nested modules found zero paths under `node_modules/react/` or `node_modules/react-dom/`. Webpack reported three size and performance warnings. Reproduce the stats with `npx webpack --mode production --profile --json=/tmp/forgejo-stats.json` from `webapp/`.
- The tested production tarball `forgejo-0.0.0+58d5807.tar.gz` had SHA-256 `ccc8217dee63a39919a01b549608444959a527c0845d460e96309e5d28c51bd5`. The version comes from the checkout used to run `make dist` and changes with the Git revision.

## Browser results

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

## Screenshots from the installed production plugin

![Create Forgejo Issue with multiple labels, an assignee and a milestone](create.png)

![Attach to Forgejo Issue with the selected issue and original message](attach.png)

![Milestone menu in the Onyx theme](dark.png)
