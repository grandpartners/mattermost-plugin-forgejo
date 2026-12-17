// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import {defineConfig} from '@playwright/test';
import {testConfig} from '@mattermost/playwright-lib';

export default defineConfig({
    testDir: './tests',
    reporter: [['list'], ['html', {open: 'never'}]],
    workers: 1,
    use: {
        baseURL: testConfig.baseURL,
        headless: testConfig.headless,
        launchOptions: {slowMo: testConfig.slowMo},
        video: {mode: 'on', size: {width: 1024, height: 768}},
    },
    projects: [
        {name: 'setup', testMatch: /integrations\.setup\.ts/},
        {
            name: 'chrome',
            testMatch: 'test.list.ts',
            use: {
                browserName: 'chromium',
                permissions: ['notifications'],
                viewport: {width: 1280, height: 1024},
                storageState: __dirname + '/.auth-user.json',
            },
            dependencies: ['setup'],
        },
    ],
});
