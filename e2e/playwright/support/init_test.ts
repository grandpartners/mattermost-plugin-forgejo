// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import path from 'node:path';
import fs from 'node:fs';

import {test, testConfig} from '@mattermost/playwright-lib';
import {Client4} from '@mattermost/client';
import {DeepPartial} from '@mattermost/types/utilities';
import {AdminConfig} from '@mattermost/types/config';

import {cleanUpBotDMs} from './utils';
import {clearKVStoreForPlugin} from './kv';
import {mockURL, runOAuthServer} from './init_mock_oauth_server';
import {preferencesForUser} from './user';

const pluginDistPath = path.join(__dirname, '../../../dist');
const pluginId = 'forgejo';

// # One time tasks
test.beforeAll(async () => {
    const adminClient = new Client4();
    adminClient.setUrl(testConfig.baseURL);
    const adminUser = await adminClient.login(testConfig.adminUsername, testConfig.adminPassword);

    // Clear KV store
    await clearKVStoreForPlugin(pluginId);

    // Run Mock OAuth server
    await runOAuthServer();

    // Upload and enable plugin
    const files = await fs.promises.readdir(pluginDistPath);
    const bundle = files.find((fname) => fname.endsWith('.tar.gz'));
    if (!bundle) {
        throw new Error('Failed to find plugin bundle in dist folder');
    }

    const bundlePath = path.join(pluginDistPath, bundle);
    const file = new File([await fs.promises.readFile(bundlePath)], bundle);
    await adminClient.uploadPlugin(file, true);
    await adminClient.enablePlugin(pluginId);

    // Configure plugin
    const config = await adminClient.getConfig();
    const newConfig: DeepPartial<AdminConfig> = {
        ServiceSettings: {
            EnableTutorial: false,
            EnableOnboardingFlow: false,
        },
        PluginSettings: {
            ...config.PluginSettings,
            Plugins: {
                ...config.PluginSettings.Plugins,
                [pluginId]: forgejoConfig,
            },
        },
    };

    await adminClient.patchConfig(newConfig);
    await adminClient.savePreferences(adminUser.id, preferencesForUser(adminUser.id));
});

// # Clear bot DM channel
test.beforeEach(async ({pw}) => {
    const {adminClient, adminUser} = await pw.getAdminClient();
    if (adminUser === null) {
        throw new Error('can not get adminUser');
    }
    await cleanUpBotDMs(adminClient, adminUser.id, pluginId);
});

type ForgejoPluginSettings = {
    connecttoprivatebydefault: boolean;
    enablecodepreview: string;
    enableleftsidebar: boolean;
    enableprivaterepo: boolean | null;
    enablewebhookeventlogging: boolean;
    encryptionkey: string;
    baseurl: string;
    uploadurl: string;
    forgejooauthclientid: string;
    forgejooauthclientsecret: string;
    forgejoorg: string | null;
    webhooksecret: string;
}

const forgejoConfig: ForgejoPluginSettings = {
    forgejooauthclientid: '',
    forgejooauthclientsecret: '',

    connecttoprivatebydefault: false,
    enablecodepreview: 'public',
    enableleftsidebar: true,
    enableprivaterepo: null,
    enablewebhookeventlogging: false,
    encryptionkey: 'S9YasItflsENXnrnKUhMJkdosXTsr6Tc',
    baseurl: mockURL,
    uploadurl: mockURL,
    forgejoorg: null,
    webhooksecret: 'w7HfrdZ+mtJKnWnsmHMh8eKzWpQH7xET',
};
