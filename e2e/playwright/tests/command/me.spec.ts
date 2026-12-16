// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

// ***************************************************************
// - [#] indicates a test step (e.g. # Go to a page)
// - [*] indicates an assertion (e.g. * Check the title)
// ***************************************************************

import {ChannelsPage, expect, test} from '@mattermost/playwright-lib';

import {messages} from '../../support/constants';
import {getGithubBotDMPageURL, waitForNewMessages} from '../../support/utils';
import {
    getBotTagFromPost,
    getPostAuthor,
} from '../../support/components/post';

export default {
    connected: () => {
        test.describe('/forgejo me', () => {
            test('from connected account', async ({page, pw}) => {
                const {adminClient, adminUser} = await pw.getAdminClient();
                if (adminUser === null) {
                    throw new Error('can not get adminUser');
                }

                const dmURL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
                await page.goto(dmURL, {waitUntil: 'load'});

                const c = new ChannelsPage(page);

                // # Run comand
                await c.postMessage('/forgejo me');

                // # Wait for new messages to ensure the last post is the one we want
                await waitForNewMessages(page);

                // # Get last post
                const post = await c.getLastPost();
                const postId = await post.getId();

                // * Verify that message is sent by the github bot
                await expect(getPostAuthor(post)).toHaveText('forgejo');
                await expect(getBotTagFromPost(post)).toBeVisible();

                // * assert intro message
                await expect(post.container.getByText('You are connected to Forgejo as')).toBeVisible();

                // * check username
                const response = await page.request.get('/plugins/forgejo/api/v1/connected');
                const {forgejo_username: username} = await response.json();
                expect(username).toBeTruthy();
                await expect(post.container.getByRole('link', {name: username, exact: true})).toBeVisible();

                // * check profile image
                await expect(post.container.getByRole('heading').locator('img')).toBeVisible();

                // # Refresh
                await page.reload();

                // * Assert that ephemeral has disappeared
                await expect(page.locator(`#post_${postId}`)).toHaveCount(0);
            });
        });
    },
    unconnected: () => {
        test.describe('/forgejo me', () => {
            test('from non connected account', async ({page, pw}) => {
                const {adminClient, adminUser} = await pw.getAdminClient();
                if (adminUser === null) {
                    throw new Error('can not get adminUser');
                }

                const dmURL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
                await page.goto(dmURL, {waitUntil: 'load'});

                const c = new ChannelsPage(page);

                // # Run comand
                await c.postMessage('/forgejo me');

                // # Wait for new messages to ensure the last post is the one we want
                await waitForNewMessages(page);

                // # Get last post
                const post = await c.getLastPost();
                const postId = await post.getId();

                // * Verify that message is sent by the github bot
                await expect(getPostAuthor(post)).toHaveText('forgejo');
                await expect(getBotTagFromPost(post)).toBeVisible();

                // * assert failure message
                await expect(post.container.getByText(messages.UNCONNECTED)).toBeVisible();

                // # Refresh
                await page.reload();

                // * Assert that ephemeral has disappeared
                await expect(page.locator(`#post_${postId}`)).toHaveCount(0);
            });
        });
    },
    noSetup: () => {
        test.describe('/forgejo me', () => {
            test('before doing setup', async ({page, pw}) => {
                const {adminClient, adminUser} = await pw.getAdminClient();
                if (adminUser === null) {
                    throw new Error('can not get adminUser');
                }

                const dmURL = await getGithubBotDMPageURL(adminClient, '', adminUser.id);
                await page.goto(dmURL, {waitUntil: 'load'});

                const c = new ChannelsPage(page);

                // # Run comand
                await c.postMessage('/forgejo me');

                // # Wait for new messages to ensure the last post is the one we want
                await waitForNewMessages(page);

                // # Get last post
                const post = await c.getLastPost();
                const postId = await post.getId();

                // * Verify that message is sent by the github bot
                await expect(getPostAuthor(post)).toHaveText('forgejo');
                await expect(getBotTagFromPost(post)).toBeVisible();

                // * assert failure message
                await expect(post.container.getByText(messages.NOSETUP)).toBeVisible();

                // # Refresh
                await page.reload();

                // * Assert that ephemeral has disappeared
                await expect(page.locator(`#post_${postId}`)).toHaveCount(0);
            });
        });
    },
};
