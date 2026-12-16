// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React, {PureComponent} from 'react';
import PropTypes from 'prop-types';

import ReactSelectSetting from '@/components/react_select_setting';

export default class ForgejoRepoSelector extends PureComponent {
    static propTypes = {
        yourOrgs: PropTypes.array.isRequired,
        theme: PropTypes.object.isRequired,
        onChange: PropTypes.func.isRequired,
        value: PropTypes.string,
        currentChannelId: PropTypes.string,
        addValidate: PropTypes.func,
        removeValidate: PropTypes.func,
        actions: PropTypes.shape({
            getOrgs: PropTypes.func.isRequired,
            getReposByOrg: PropTypes.func.isRequired,
        }).isRequired,
    };

    state = {org: '', repos: [], loading: false};
    request = 0;

    async componentDidMount() {
        const request = ++this.request;
        const {data} = await this.props.actions.getOrgs();
        if (request === this.request && data?.length === 1) {
            this.onChangeForOrg(null, data[0].login);
        }
    }

    componentWillUnmount() {
        this.request++;
    }

    onChangeForOrg = async (_, org) => {
        const request = ++this.request;
        this.props.onChange(null);
        this.setState({org, repos: [], loading: true});
        const {data} = await this.props.actions.getReposByOrg(org, this.props.currentChannelId);

        // Ignore results for a previous organization, even if it was selected again.
        if (request !== this.request) {
            return;
        }
        const repos = data?.repos || [];
        const preferred = repos.find((repo) => repo.full_name === data.defaultRepo?.full_name);
        const fallback = data?.defaultRepo;
        if (!repos.length && fallback?.full_name && org.split(',').includes(fallback.full_name.split('/')[0])) {
            this.setState({repos: [fallback], loading: false});
            this.selectRepo(fallback);
            return;
        }
        this.setState({repos, loading: false});
        this.selectRepo(preferred || repos[0]);
    };

    selectRepo = (repo) => {
        this.props.onChange(repo ? {name: repo.full_name, permissions: repo.permissions} : null);
    };

    onChangeForRepo = (_, name) => {
        this.selectRepo(this.state.repos.find((repo) => repo.full_name === name));
    };

    render() {
        const orgOptions = this.props.yourOrgs.map((org) => ({value: org.login, label: org.login}));

        const {repos} = this.state;
        const repoOptions = repos.map((repo) => ({value: repo.full_name, label: repo.name}));

        let orgSelector = null;
        let helperTextForRepoSelector = 'Returns Forgejo repositories connected to the user account';

        // If there are no organizations for authenticated user, then don't show organization selector
        if (orgOptions.length > 1) {
            orgSelector = (
                <>
                    <ReactSelectSetting
                        name={'org'}
                        label={'Organization'}
                        limitOptions={true}
                        required={true}
                        onChange={this.onChangeForOrg}
                        options={orgOptions}
                        isMulti={false}
                        key={'org'}
                        theme={this.props.theme}
                        addValidate={this.props.addValidate}
                        removeValidate={this.props.removeValidate}
                        value={orgOptions.find((option) => option.value === this.state.org) || null}
                    />
                    <div
                        className='help-text'
                        style={{marginBottom: '15px'}}
                    >
                        {'Returns Forgejo organizations connected to the user account'}
                    </div>
                </>
            );
            helperTextForRepoSelector = 'Returns Forgejo repositories under selected organizations';
        }

        return (
            <div className={'form-group margin-bottom x3'}>
                {orgSelector}
                <ReactSelectSetting
                    name={'repo'}
                    label={'Repository'}
                    limitOptions={true}
                    required={true}
                    onChange={this.onChangeForRepo}
                    options={repoOptions}
                    isMulti={false}
                    key={this.state.org}
                    isLoading={this.state.loading}
                    theme={this.props.theme}
                    addValidate={this.props.addValidate}
                    removeValidate={this.props.removeValidate}
                    value={repoOptions.find((option) => option.value === this.props.value) || null}
                />
                <div className={'help-text'}>
                    {helperTextForRepoSelector}
                </div>
            </div>
        );
    }
}
