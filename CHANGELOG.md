# Changelog

## Unreleased

- **Breaking change** — Mattermost 12.2.0 is now the minimum supported server version. Earlier releases are no longer supported.
- Fixed React error #284 when opening **Create Forgejo Issue** and **Attach to Forgejo Issue** from a message. Forms now reset between messages, preserve drafts after failures and prevent duplicate submissions.
- Migrated to React 19, React Redux 9, Redux 5, React Select 5, Node.js 24 LTS and React Testing Library. Both Webpack modes use the host JSX runtime. Debug builds work with Mattermost's content security policy.
- Cleared stale issue attributes on repository changes, switched the right sidebar to native scrolling and updated Markdown link previews for the configured Forgejo server.
