// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

// ***************************************************************
// - [#] indicates a test step (e.g. # Go to a page)
// - [*] indicates an assertion (e.g. * Check the title)
// ***************************************************************

import {ChannelsPage, expect, test} from '@mattermost/playwright-lib';

import {fillTextField, postMessage, submitDialog, clickPostAction, getGithubBotDMPageURL, getPostMessageLocatorId, waitForNewMessages} from '../support/utils';

const GITHUB_CONNECT_LINK = '/plugins/forgejo/oauth/connect';
const TEST_CLIENT_ID = 'a'.repeat(20);
const TEST_CLIENT_SECRET = 'b'.repeat(40);

export default {
    setup: () => {
        test('/forgejo setup', async ({pw, page}) => {
            const {adminClient, adminUser} = await pw.getAdminClient();
            if (adminUser === null) {
                throw new Error('can not get adminUser');
            }

            const URL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
            await page.goto(URL, {waitUntil: 'load'});

            const c = new ChannelsPage(page);

            // # Run setup command
            await postMessage('/forgejo setup', c);

            // # Wait for new messages to ensure the last post is the one we want
            // await waitForNewMessages(page);
            await page.waitForTimeout(1000);

            // # Go through prompts of setup flow
            await clickPostAction('Continue', c);
            await clickPostAction("I'll do it myself", c);
            await clickPostAction('No', c);
            await clickPostAction('Continue', c);
            await clickPostAction('Continue', c);

            // # Fill out interactive dialog for Forgejo client id and client secret
            await fillTextField('client_id', TEST_CLIENT_ID, page);
            await fillTextField('client_secret', TEST_CLIENT_SECRET, page);
            await submitDialog(page);

            const connectLink = page.getByRole('link', {name: 'here', exact: true});
            await expect(connectLink.locator('..')).toHaveText('Go here to connect your account.');
            await expect(connectLink).toHaveAttribute('href', new RegExp(GITHUB_CONNECT_LINK));
            await connectLink.click();

            // # Say no to "Create a webhook"
            await clickPostAction('No', c);

            // # Say no to "Broadcast to channel"
            await clickPostAction('Not now', c);
        });
    },
    connect: () => {
        test('/forgejo connect', async ({page, pw}) => {
            const {adminClient, adminUser} = await pw.getAdminClient();
            if (adminUser === null) {
                throw new Error('can not get adminUser');
            }

            const URL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
            await page.goto(URL, {waitUntil: 'load'});

            const c = new ChannelsPage(page);

            // # Run connect command
            await postMessage('/forgejo connect', c);

            // # Wait for new messages to ensure the last post is the one we want
            await waitForNewMessages(page);

            let post = await c.getLastPost();
            let postId = await post.getId();
            let locatorId = getPostMessageLocatorId(postId);

            let text = await page.locator(locatorId).innerText();
            expect(text).toEqual('Click here to link your Forgejo account.');

            // * Verify connect link has correct URL
            const connectLinkLocator = `${locatorId} a`;
            const href = await page.locator(connectLinkLocator).getAttribute('href');
            expect(href).toMatch(GITHUB_CONNECT_LINK);

            await page.click(connectLinkLocator);
            await page.waitForTimeout(2000);

            post = await c.getLastPost();
            postId = await post.getId();
            locatorId = getPostMessageLocatorId(postId);

            text = await page.locator(locatorId).innerText();
            expect(text).toContain('Welcome to the Mattermost Forgejo Plugin!');
        });
    },
    disconnect: () => {
        test('/forgejo disconnect', async ({page, pw}) => {
            const {adminClient, adminUser} = await pw.getAdminClient();
            if (adminUser === null) {
                throw new Error('can not get adminUser');
            }

            const URL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
            await page.goto(URL, {waitUntil: 'load'});

            const c = new ChannelsPage(page);

            // # Run connect command
            await postMessage('/forgejo disconnect', c);

            // # Wait for new messages to ensure the last post is the one we want
            await waitForNewMessages(page);

            const post = await c.getLastPost();
            const postId = await post.getId();
            const locatorId = getPostMessageLocatorId(postId);
            const text = await page.locator(locatorId).innerText();
            await expect(text).toContain('Disconnected your Forgejo account');
        });
    },
};
