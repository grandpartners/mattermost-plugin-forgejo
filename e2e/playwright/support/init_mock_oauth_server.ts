// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

/* eslint-disable no-console */
/* eslint-disable no-process-env */
import {ExpiryAlgorithms, makeOAuthServer} from '../mock_oauth_server/mock_oauth_server';

export const mockURL = process.env.PLUGIN_E2E_MOCK_OAUTH_SERVER_URL || 'http://localhost:8080';

export const runOAuthServer = async () => {
    const defaultAuthorizePrefix = '/login/oauth'; // Used by GitHub
    const authorizeURLPrefix = process.env.OAUTH_AUTHORIZE_URL_PREFIX || defaultAuthorizePrefix;

    const mattermostSiteURL = process.env.MM_SERVICESETTINGS_SITEURL || 'http://localhost:8065';
    const pluginId = process.env.MM_PLUGIN_ID || 'forgejo';

    const app = makeOAuthServer({
        authorizeURLPrefix,
        mattermostSiteURL,
        mockOAuthAccessToken: 'test-fixture',
        pluginId,
        expiryAlgorithm: ExpiryAlgorithms.NO_EXPIRY,
    });

    // Keep the command tests independent of personal accounts and mutable remote data.
    const user = {id: 1, login: 'ada', html_url: `${mockURL}/ada`, avatar_url: `${mattermostSiteURL}/static/images/favicon/favicon-32x32.png`};
    const repository = {name: 'app', full_name: 'ada/app', owner: user, html_url: `${mockURL}/ada/app`};
    app.get('/api/v1/user', (_, res) => res.json(user));
    app.get('/api/v1/repos/issues/search', (req, res) => {
        const pulls = req.query.type === 'pulls';
        const items = Array.from({length: pulls ? 1 : 19}, (_, index) => ({
            repository,
            user,
            number: index + 1,
            title: `Item ${index + 1}`,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
            html_url: `${repository.html_url}/${pulls ? 'pulls' : 'issues'}/${index + 1}`,
        }));
        res.json(items);
    });
    app.get('/api/v1/notifications', (_, res) => res.json([{
        repository,
        subject: {type: 'Issue', title: 'Review', url: `${repository.html_url}/issues/1`, latest_comment_url: ''},
    }]));

    const port = Number(new URL(mockURL).port);
    app.listen(port, () => {
        console.log(`Mock OAuth server listening on port ${port}`);
    });
};
