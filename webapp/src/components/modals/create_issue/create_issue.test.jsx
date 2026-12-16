// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React from 'react';
import {act, fireEvent, render, screen, waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {Provider} from 'react-redux';
import {applyMiddleware, createStore} from 'redux';
import {thunk} from 'redux-thunk';

import {openAttachCommentToIssueModal, openCreateIssueModal} from '@/actions';
import Client from '@/client';
import reducer from '@/reducers';
import {handleOpenCreateIssueModal} from '@/websocket';
import AttachIssueModal from '@/components/modals/attach_comment_to_issue';

import CreateIssueModal from './index';

jest.mock('@/client', () => ({
    getOrganizations: jest.fn(),
    getRepositoriesByOrganization: jest.fn(),
    getLabels: jest.fn(),
    getAssignees: jest.fn(),
    getMilestones: jest.fn(),
    createIssue: jest.fn(),
    searchIssues: jest.fn(),
    attachCommentToIssue: jest.fn(),
}));

const theme = {centerChannelColor: '#222222', centerChannelBg: '#ffffff'};
const post = {id: 'first', channel_id: 'source', message: 'Original text'};
const second = {id: 'second', message: 'New message'};
const repo = {name: 'app', full_name: 'team/app', permissions: {push: true}};
const readOnly = {name: 'docs', full_name: 'team/docs', permissions: {push: false}};
const issue = {number: 42, title: 'Search result', repository_url: 'https://forge.example/api/v1/repos/team/app'};

beforeEach(() => {
    Client.getOrganizations.mockResolvedValue([{login: 'team'}]);
    Client.getRepositoriesByOrganization.mockResolvedValue({repos: [repo, readOnly]});
    Client.getLabels.mockResolvedValue([{name: 'bug'}, {name: 'ui'}]);
    Client.getAssignees.mockResolvedValue([{login: 'ann'}, {login: 'lee'}]);
    Client.getMilestones.mockResolvedValue([{id: 18, number: 1, title: 'Spring'}, {number: 2, title: 'Fall'}]);
    Client.createIssue.mockResolvedValue({number: 42});
    Client.searchIssues.mockResolvedValue([issue]);
    Client.attachCommentToIssue.mockResolvedValue({id: 1});
});

function setup(action = openCreateIssueModal(post.id)) {
    const entities = {channels: {currentChannelId: 'channel'}, posts: {posts: {first: post, second}}};
    const store = createStore((state = {}, event) => ({
        entities,
        'plugins-forgejo': reducer(state['plugins-forgejo'], event),
    }), applyMiddleware(thunk));
    render(
        <Provider store={store}>
            <CreateIssueModal theme={theme}/>
            <AttachIssueModal theme={theme}/>
        </Provider>,
    );
    if (action) {
        act(() => store.dispatch(action));
    }
    return {store, user: userEvent.setup()};
}

const title = () => screen.getByLabelText('Title for the Forgejo Issue');
const description = () => screen.getByLabelText('Description for the Forgejo Issue');
const button = (name) => screen.getByRole('button', {name});

async function select(user, label, name) {
    await user.click(screen.getByLabelText(label));
    await user.click(await screen.findByRole('option', {name}));
    await user.click(title());
}

test('T01 opens one real dialog and allows editing the post description', async () => {
    const {user} = setup();
    await screen.findByText('app');
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    expect(description()).toHaveValue(post.message);
    await user.type(description(), '!');
    expect(description()).toHaveValue(post.message + '!');
    expect(title()).toHaveAttribute('maxlength', '256');
});

test.each(['A'.repeat(280), ''])('T02/T03 opens via the channel event with or without a title (%#)', async (text) => {
    const {store, user} = setup(null);
    act(() => handleOpenCreateIssueModal(store)({data: {channel_id: 'origin', title: text}}));
    await screen.findByText('app');
    expect(Client.getRepositoriesByOrganization).toHaveBeenCalledWith('team', 'origin');
    expect(title()).toHaveValue(text.slice(0, 256));
    expect(description()).toHaveValue('');
    if (!text) {
        await user.type(title(), 'Manual');
    }
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith({
        title: text.slice(0, 256) || 'Manual',
        channel_id: 'origin',
        post_id: '',
        repo: 'team/app',
        body: '',
        labels: [],
        assignees: [],
        milestone: null,
    });
});

test('T04 rejects empty and whitespace-only titles', async () => {
    const {user} = setup();
    await screen.findByText('app');
    await user.click(button('Submit'));
    expect(screen.getByText('This field is required.')).toBeVisible();
    await user.type(title(), '   ');
    await user.click(button('Submit'));
    expect(Client.createIssue).not.toHaveBeenCalled();
});

test('T05 requires a repository', async () => {
    Client.getRepositoriesByOrganization.mockResolvedValue({repos: []});
    const {user} = setup();
    await user.type(title(), 'New issue');
    await user.click(button('Submit'));
    expect(screen.getByText('This field is required.')).toBeVisible();
    expect(Client.createIssue).not.toHaveBeenCalled();
});

test('T06/T12/T13 sends primitives, prefers milestone id and closes on success', async () => {
    const {user} = setup();
    await user.type(title(), '  New issue  ');
    await user.type(description(), ' edited');
    await select(user, 'Labels', 'bug');
    await select(user, 'Labels', 'ui');
    await select(user, 'Assignees', 'ann');
    await select(user, 'Assignees', 'lee');
    await select(user, 'Milestone', 'Spring');
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith({
        title: 'New issue',
        body: 'Original text edited',
        post_id: 'first',
        repo: 'team/app',
        labels: ['bug', 'ui'],
        assignees: ['ann', 'lee'],
        milestone: 18,
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

test('T07 keeps the form after an API error and permits manual retry', async () => {
    const realClient = jest.requireActual('@/client').default;
    realClient.setServerRoute('/chat');
    const previousFetch = global.fetch;
    global.fetch = jest.fn().mockResolvedValue({
        ok: false,
        status: 422,
        text: async () => JSON.stringify({id: 'create', message: 'Permission denied', status_code: 422}),
    });
    Client.createIssue.mockImplementationOnce(realClient.createIssue);
    const {user} = setup();
    await user.type(title(), 'Keep me');
    await select(user, 'Milestone', 'Fall');
    await user.click(button('Submit'));
    try {
        expect(await screen.findByRole('alert')).toHaveTextContent(/^Permission denied$/);
        expect(global.fetch).toHaveBeenCalledWith('/chat/plugins/forgejo/api/v1/createissue', expect.objectContaining({method: 'post'}));
        await expect(Client.createIssue.mock.results[0].value).rejects.toMatchObject({status_code: 422, message: 'Permission denied'});
    } finally {
        global.fetch = previousFetch;
    }
    expect(title()).toHaveValue('Keep me');
    expect(Client.createIssue).toHaveBeenCalledTimes(1);
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledTimes(2);
    expect(Client.createIssue).toHaveBeenLastCalledWith(expect.objectContaining({milestone: 2}));
});

test('T08/T09 blocks submission while pending and isolates a reopened form', async () => {
    let resolve;
    Client.createIssue.mockReturnValueOnce(new Promise((done) => {
        resolve = done;
    }));
    const {store, user} = setup();
    await user.type(title(), 'Old draft');
    await user.click(button('Submit'));
    expect(button(/Submitting/)).toBeDisabled();
    fireEvent.submit(screen.getByRole('form'));
    expect(Client.createIssue).toHaveBeenCalledTimes(1);
    await user.click(button('Cancel'));
    act(() => store.dispatch(openCreateIssueModal(second.id)));
    await act(async () => resolve({number: 1}));
    expect(title()).toHaveValue('');
    expect(description()).toHaveValue(second.message);
    await user.click(button(/Close/));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

test('T10/T11 switching to a repository without push hides and clears all attributes', async () => {
    const {user} = setup();
    await user.type(title(), 'New issue');
    await select(user, 'Labels', 'bug');
    await select(user, 'Assignees', 'ann');
    await select(user, 'Milestone', 'Spring');
    await select(user, 'Repository', 'docs');
    expect(screen.queryByLabelText('Labels')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Assignees')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Milestone')).not.toBeInTheDocument();
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith(expect.objectContaining({repo: 'team/docs', labels: [], assignees: [], milestone: null}));
});

test.each(['team', 'TEAM', 'Other, TEAM'])('T14 submits the channel default for configured organizations "%s"', async (login) => {
    Client.getOrganizations.mockResolvedValue([{login}]);
    Client.getRepositoriesByOrganization.mockResolvedValue({repos: [readOnly, repo], defaultRepo: repo});
    const {user} = setup();
    await user.type(title(), 'Channel default');
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith(expect.objectContaining({repo: 'team/app'}));
});

test('T14 selects the channel default only within the chosen organization', async () => {
    Client.getOrganizations.mockResolvedValue([{login: 'team'}, {login: 'other'}]);
    Client.getRepositoriesByOrganization.mockResolvedValueOnce({repos: [readOnly, repo], defaultRepo: repo}).
        mockResolvedValueOnce({repos: [], defaultRepo: repo});
    const {user} = setup();
    await screen.findByLabelText('Organization');
    expect(Client.getRepositoriesByOrganization).not.toHaveBeenCalled();
    await select(user, 'Organization', 'team');
    expect(Client.getRepositoriesByOrganization).toHaveBeenCalledWith('team', 'source');
    await screen.findByText('app');
    await select(user, 'Organization', 'other');
    expect(screen.queryByText('app')).not.toBeInTheDocument();
    await user.type(title(), 'New issue');
    await user.click(button('Submit'));
    expect(Client.createIssue).not.toHaveBeenCalled();
});

test('T15–T18 searches, retries and attaches the original message', async () => {
    const {user, store} = setup(openAttachCommentToIssueModal(post.id));
    expect(screen.getByLabelText('Message Attached to Forgejo Issue')).toHaveAttribute('readonly');
    expect(screen.getByDisplayValue(post.message)).toBeVisible();
    expect(button('Attach')).toBeDisabled();
    await user.type(screen.getByLabelText('Forgejo Issue'), 'Search');
    await waitFor(() => expect(Client.searchIssues).toHaveBeenCalledWith('Search'));
    await user.click(await screen.findByRole('option', {name: 'team/app, #42: Search result'}));
    Client.attachCommentToIssue.mockRejectedValueOnce(new Error('Try again'));
    await user.click(button('Attach'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
    expect(Client.attachCommentToIssue).toHaveBeenCalledTimes(1);
    await user.click(button('Attach'));
    expect(Client.attachCommentToIssue).toHaveBeenLastCalledWith({post_id: 'first', owner: 'team', repo: 'app', number: 42, comment: post.message});
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    act(() => store.dispatch(openAttachCommentToIssueModal(second.id)));
    expect(button('Attach')).toBeDisabled();
    expect(screen.getByDisplayValue(second.message)).toBeVisible();
    await user.click(button(/Close/));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
});

test('T11/T14 ignores a late response for the previous organization', async () => {
    Client.getOrganizations.mockResolvedValue([{login: 'old'}, {login: 'team'}]);
    let resolve;
    Client.getRepositoriesByOrganization.mockReturnValueOnce(new Promise((done) => {
        resolve = done;
    }));
    const {user} = setup();
    await screen.findByLabelText('Organization');
    await select(user, 'Organization', 'old');
    await select(user, 'Organization', 'team');
    await screen.findByText('app');
    await act(async () => resolve({repos: [{name: 'stale', full_name: 'old/stale'}]}));
    expect(screen.queryByText('stale')).not.toBeInTheDocument();
    expect(screen.getByText('app')).toBeVisible();
});

test('T12/T13 clearing the last label and milestone restores the empty payload', async () => {
    const {user} = setup();
    await user.type(title(), 'Clear values');
    await select(user, 'Labels', 'bug');
    await select(user, 'Milestone', 'Spring');
    const clearSelection = async (name) => {
        await user.click(screen.getByLabelText(name));
        await user.keyboard('{Backspace}');
        await user.click(title());
    };
    await clearSelection('Labels');
    await clearSelection('Milestone');
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith(expect.objectContaining({labels: [], milestone: null}));
});

test('T15/T17 prevents double attachment and ignores completion after cancellation', async () => {
    let resolve;
    Client.attachCommentToIssue.mockReturnValueOnce(new Promise((done) => {
        resolve = done;
    }));
    const {user, store} = setup(openAttachCommentToIssueModal(post.id));
    await user.click(screen.getByLabelText('Forgejo Issue'));
    await user.click(await screen.findByRole('option', {name: /#42:/}));
    await user.click(button('Attach'));
    fireEvent.submit(screen.getByRole('form'));
    expect(button(/Attaching/)).toBeDisabled();
    expect(Client.attachCommentToIssue).toHaveBeenCalledTimes(1);
    await user.click(button('Cancel'));
    act(() => store.dispatch(openAttachCommentToIssueModal(second.id)));
    await act(async () => resolve({id: 1}));
    expect(screen.getByDisplayValue(second.message)).toBeVisible();
    expect(button('Attach')).toBeDisabled();
});

test.each(['issue', 'comment'])('T08 keeps the %s POST locked across cancel and reopen for the same post', async (kind) => {
    const create = kind === 'issue';
    const submit = create ? Client.createIssue : Client.attachCommentToIssue;
    const open = create ? openCreateIssueModal : openAttachCommentToIssueModal;
    const {promise, resolve} = Promise.withResolvers();
    submit.mockReturnValueOnce(promise);
    const {user, store} = setup(open(post.id));
    const fill = async () => {
        if (create) {
            await screen.findByText('app');
            await user.type(title(), 'Duplicate');
        } else {
            await user.click(screen.getByLabelText('Forgejo Issue'));
            await user.click(await screen.findByRole('option', {name: /#42:/}));
        }
    };
    await fill();
    await user.click(button(create ? 'Submit' : 'Attach'));
    await user.click(button('Cancel'));
    act(() => store.dispatch(open(post.id)));
    await fill();
    expect(button(create ? /Submitting/ : /Attaching/)).toBeDisabled();
    fireEvent.submit(screen.getByRole('form'));
    expect(submit).toHaveBeenCalledTimes(1);
    await act(async () => resolve({id: 1}));
    expect(button(create ? 'Submit' : 'Attach')).toBeEnabled();
    expect(submit).toHaveBeenCalledTimes(1);
});

test.each([
    ['getOrganizations', 'organizations'],
    ['getRepositoriesByOrganization', 'repositories'],
])('T14 offers manual retry after %s fails', async (method, resource) => {
    Client[method].mockRejectedValueOnce(new Error('Unavailable'));
    const {user} = setup();
    expect(await screen.findByRole('alert')).toHaveTextContent(`Failed to load ${resource}. Unavailable`);
    await user.type(title(), 'Keep draft');
    expect(Client[method]).toHaveBeenCalledTimes(1);
    await user.click(button('Retry'));
    await screen.findByText('app');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(title()).toHaveValue('Keep draft');
    expect(Client[method]).toHaveBeenCalledTimes(2);
});

test('T14 selects an accessible channel default outside the current page of results', async () => {
    Client.getRepositoriesByOrganization.mockResolvedValue({repos: [readOnly], defaultRepo: repo});
    const {user} = setup();
    await screen.findByText('app');
    await user.type(title(), 'Channel default');
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith(expect.objectContaining({repo: 'team/app'}));
});

test('T14 ignores a separately returned default without read access', async () => {
    Client.getRepositoriesByOrganization.mockResolvedValue({repos: [readOnly], defaultRepo: {...repo, permissions: {pull: false}}});
    const {user} = setup();
    await screen.findByText('docs');
    await user.click(screen.getByLabelText('Repository'));
    expect(screen.queryByText('app')).not.toBeInTheDocument();
});

test('T09/T14 a late organization list cannot invalidate a different form', async () => {
    const {promise, resolve} = Promise.withResolvers();
    Client.getOrganizations.mockReturnValueOnce(promise);
    const {user, store} = setup();
    await user.click(button('Cancel'));
    act(() => store.dispatch(openCreateIssueModal(second.id)));
    await screen.findByText('app');
    await act(async () => resolve([{login: 'old'}, {login: 'other'}]));
    expect(screen.queryByLabelText('Organization')).not.toBeInTheDocument();
    await user.type(title(), 'Second');
    await user.click(button('Submit'));
    expect(Client.createIssue).toHaveBeenCalledWith(expect.objectContaining({repo: 'team/app', post_id: second.id}));
});

test('T16 disables an issue if the search API supplies the locked flag', async () => {
    Client.searchIssues.mockResolvedValue([{...issue, locked: true}]);
    const {user} = setup(openAttachCommentToIssueModal(post.id));
    await user.click(screen.getByLabelText('Forgejo Issue'));
    const locked = await screen.findByRole('option', {name: /#42:/});
    expect(locked).toHaveAttribute('aria-disabled', 'true');
    await user.click(locked);
    expect(button('Attach')).toBeDisabled();
});
