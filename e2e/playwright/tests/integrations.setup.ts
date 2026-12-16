// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import {test as setup} from '@mattermost/playwright-lib';

const authFile = __dirname + '/../.auth-user.json';

setup('authenticate', async ({page, pw}) => {
    const {adminClient, adminUser} = await pw.getAdminClient();
    if (adminUser === null) {
        throw new Error('authenticate: can not get adminUser');
    }
    if (!(await adminClient.getTeamsForUser(adminUser.id)).length) {
        await pw.createNewTeam(adminClient);
    }
    await pw.hasSeenLandingPage();
    const login = pw.loginPage;
    await login.goto();
    await login.login(adminUser);
    await page.context().storageState({path: authFile});
});
