// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import assert from 'node:assert/strict';

const {PW_BASE_URL, MM_TOKEN, LOCKED_ISSUE, SEARCH_TERM} = process.env;
assert(PW_BASE_URL && MM_TOKEN && SEARCH_TERM, 'Set PW_BASE_URL, MM_TOKEN and SEARCH_TERM');
const match = LOCKED_ISSUE?.match(/^([\w.-]+\/[\w.-]+)#(\d+)$/);
assert(match, 'Set LOCKED_ISSUE to owner/repo#number for a locked Forgejo issue');
const [, repo, number] = match;
const url = new URL(`${PW_BASE_URL.replace(/\/$/, '')}/plugins/forgejo/api/v1/searchissues`);
url.searchParams.set('term', SEARCH_TERM);
const response = await fetch(url, {headers: {Authorization: `Bearer ${MM_TOKEN}`}, redirect: 'error'});
assert(response.ok, `Issue search returned HTTP ${response.status}`);
const results = await response.json();
const issue = results.find((item) => item.number === Number(number) && item.repository_url.endsWith(`/${repo}`));
assert(issue, 'The locked issue was missing from the search results');
assert.equal(issue.locked, true, 'Issue search must return locked=true for the locked fixture');
