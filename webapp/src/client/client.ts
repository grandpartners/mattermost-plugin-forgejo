// Copyright (c) 2018-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import {Client4} from 'mattermost-redux/client';
import {ClientError} from '@mattermost/client';

import {ConnectedData, ForgejoIssueData, ForgejoLabel, ForgejoUsersData, ForgejoIssueCommentData, MentionsData, MilestoneData, PrsDetailsData, SidebarContentData, YourReposData, ForgejoPullRequestData, ChannelRepositoriesData, RepositoryData, Organization} from '../types/forgejo_types';

import manifest from '../manifest';
import {getErrorMessage} from '../utils/user_utils';

export type ApiError = {
    id: string;
    message: string;
    status_code: number;
};

export default class Client {
    url!: string;

    setServerRoute(url: string) {
        this.url = url + `/plugins/${manifest.id}/api/v1`;
    }

    getConnected = async (reminder = false) => {
        return this.doGet<ConnectedData>(`${this.url}/connected?reminder=${reminder}`);
    }

    getSidebarContent = async () => {
        return this.doGet<SidebarContentData>(`${this.url}/lhs-content`);
    }

    getOrganizations = async (): Promise<Organization[] | ApiError> => {
        return this.doGet<Organization[]>(`${this.url}/organizations?includeLoggedInUser=true`);
    }

    getRepositoriesByChannelID = async (channelId: string): Promise<ChannelRepositoriesData | ApiError> => {
        return this.doGet<ChannelRepositoriesData>(`${this.url}/repositories?channelId=${channelId}`);
    }

    getRepositoriesByOrganization = async (organization: string, channelId: string): Promise<YourReposData | ApiError> => {
        return this.doGet<YourReposData>(`${this.url}/repos_by_org?organization=${organization}&channelId=${channelId}`);
    }

    getPrsDetails = async (prList: {url: string, number: number}[]) => {
        return this.doPost<PrsDetailsData[]>(`${this.url}/prsdetails`, prList);
    }

    getMentions = async () => {
        return this.doGet<MentionsData[]>(`${this.url}/mentions`);
    }

    getForgejoUser = async (userID: string) => {
        return this.doPost<ForgejoUsersData>(`${this.url}/user`, {user_id: userID});
    }

    getRepositories = async () => {
        return this.doGet<YourReposData[]>(`${this.url}/repositories`);
    }

    getLabels = async (repo: string) => {
        return this.doGet<ForgejoLabel[]>(`${this.url}/labels?repo=${repo}`);
    }

    getAssignees = async (repo: string) => {
        return this.doGet<ForgejoUsersData[]>(`${this.url}/assignees?repo=${repo}`);
    }

    getMilestones = async (repo: string) => {
        return this.doGet<MilestoneData[]>(`${this.url}/milestones?repo=${repo}`);
    }

    createIssue = async (payload: CreateIssuePayload) => {
        return this.doPost<ForgejoIssueData>(`${this.url}/createissue`, payload);
    }

    searchIssues = async (searchTerm: string) => {
        return this.doGet<ForgejoIssueData[]>(`${this.url}/searchissues?term=${searchTerm}`);
    }

    attachCommentToIssue = async (payload: AttachCommentToIssuePayload) => {
        return this.doPost<ForgejoIssueCommentData>(`${this.url}/createissuecomment`, payload);
    }

    getIssue = async (owner: string, repo: string, issueNumber: number) => {
        return this.doGet<ForgejoIssueData>(`${this.url}/issue?owner=${owner}&repo=${repo}&number=${issueNumber}`);
    }

    getPullRequest = async (owner: string, repo: string, prNumber: number) => {
        return this.doGet<ForgejoPullRequestData>(`${this.url}/pr?owner=${owner}&repo=${repo}&number=${prNumber}`);
    }

    private request = async <T>(url: string, method: string, body?: unknown): Promise<T | ApiError> => {
        const options = {
            method,
            headers: {'X-Timezone-Offset': new Date().getTimezoneOffset().toString()},
            body: JSON.stringify(body),
        };

        let response;
        try {
            response = await fetch(url, Client4.getOptions(options));
        } catch (error) {
            throw new ClientError(Client4.url, {
                message: 'Could not reach the server. Please try again.',
                status_code: 500,
                url,
            });
        }
        if (!response.ok) {
            const message = getErrorMessage(await response.text());
            throw new ClientError(Client4.url, {
                message: message || `Request failed (HTTP ${response.status}).`,
                status_code: response.status,
                url,
            });
        }
        return response.json();
    };

    private doGet<T>(url: string) {
        return this.request<T>(url, 'get');
    }

    doPost<T>(url: string, body: Object) {
        return this.request<T>(url, 'post', body);
    }

    doDelete = (url: string) => this.request(url, 'delete');
    doPut = <T, Body>(url: string, body: Body) => this.request<T>(url, 'put', body);
}
