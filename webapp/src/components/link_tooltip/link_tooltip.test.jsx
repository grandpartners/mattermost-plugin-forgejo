// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React from 'react';
import {render, screen} from '@testing-library/react';

import Client from '@/client';

import {LinkTooltip} from './link_tooltip';

jest.mock('@/client', () => ({getIssue: jest.fn()}));

test('T19 opens Markdown links safely and does not render raw HTML', async () => {
    Client.getIssue.mockResolvedValue({
        state: 'open',
        title: 'Example',
        number: 1,
        created_at: '2025-01-01',
        body: '[Docs](https://example.test/help) <img src="x" onerror="alert(1)">',
    });
    render(
        <LinkTooltip
            connected={true}
            show={true}
            baseURL='https://forge.example/git/'
            href='https://forge.example/git/team/app/issues/1'
            theme={{centerChannelBg: '#222222', centerChannelColor: '#ffffff'}}
        />,
    );
    const link = await screen.findByRole('link', {name: 'Docs'});
    expect(link).toHaveAttribute('href', 'https://example.test/help');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
});

test('T19 clears private previews across disconnect, empty responses and server changes', async () => {
    const props = {
        connected: true,
        show: true,
        baseURL: 'https://forge.example',
        href: 'https://forge.example/team/app/issues/1',
        theme: {centerChannelBg: '#222222', centerChannelColor: '#ffffff'},
    };
    const issue = {title: 'Private issue', number: 1, state: 'open'};
    Client.getIssue.mockResolvedValueOnce(issue).mockResolvedValueOnce(null).mockResolvedValueOnce(issue);
    const {rerender} = render(<LinkTooltip {...props}/>);
    await screen.findByText(issue.title);
    rerender(
        <LinkTooltip
            {...props}
            connected={false}
        />,
    );
    expect(screen.queryByText(issue.title)).not.toBeInTheDocument();
    rerender(<LinkTooltip {...props}/>);
    expect(Client.getIssue).toHaveBeenCalledTimes(2);
    expect(screen.queryByText(issue.title)).not.toBeInTheDocument();
    rerender(
        <LinkTooltip
            {...props}
            show={false}
        />,
    );
    rerender(<LinkTooltip {...props}/>);
    await screen.findByText(issue.title);
    rerender(
        <LinkTooltip
            {...props}
            baseURL='https://other.example'
        />,
    );
    expect(screen.queryByText(issue.title)).not.toBeInTheDocument();
});
