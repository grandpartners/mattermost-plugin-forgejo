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
        channelId: PropTypes.string.isRequired,
        addValidate: PropTypes.func,
        removeValidate: PropTypes.func,
        actions: PropTypes.shape({
            getOrgs: PropTypes.func.isRequired,
            getReposByOrg: PropTypes.func.isRequired,
        }).isRequired,
    };

    state = {org: '', repos: [], loading: true, error: ''};
    request = 0;

    componentDidMount() {
        this.loadOrgs();
    }

    componentWillUnmount() {
        this.request++;
    }

    loadOrgs = async () => {
        const request = ++this.request;
        this.setState({loading: true, error: ''});
        const {data, error} = await this.props.actions.getOrgs(() => request === this.request);
        if (request !== this.request) {
            return;
        }
        if (error) {
            this.setState({loading: false, error: 'Failed to load organizations. ' + (error.message || '')});
        } else if (data?.length === 1) {
            this.onChangeForOrg(null, data[0].login);
        } else {
            this.setState({loading: false});
        }
    };

    onChangeForOrg = async (_, org) => {
        const request = ++this.request;
        this.props.onChange(null);
        this.setState({org, repos: [], loading: true, error: ''});
        const {data, error} = await this.props.actions.getReposByOrg(org, this.props.channelId, () => request === this.request);
        if (request !== this.request) {
            return;
        }
        if (error) {
            this.setState({loading: false, error: 'Failed to load repositories. ' + (error.message || '')});
            return;
        }

        const repos = data?.repos || [];
        const preferred = data?.defaultRepo;
        const [owner, name] = preferred?.full_name?.split('/') || [];
        const sameOrg = org.split(',').some((login) => login.trim().toLowerCase() === owner?.toLowerCase());

        // The server fetches the channel default separately from the paginated list.
        let selected;
        let options = repos;
        if (sameOrg && name && preferred.name === name && preferred.permissions?.pull !== false) {
            selected = repos.find((repo) => repo.full_name === preferred.full_name);
            if (!selected) {
                selected = preferred;
                options = [preferred, ...repos];
            }
        }
        this.setState({repos: options, loading: false});
        this.selectRepo(selected || repos[0]);
    };

    retry = () => {
        if (this.state.org) {
            this.onChangeForOrg(null, this.state.org);
        } else {
            this.loadOrgs();
        }
    };

    selectRepo = (repo) => {
        this.props.onChange(repo ? {name: repo.full_name, permissions: repo.permissions} : null);
    };

    onChangeForRepo = (_, name) => {
        this.selectRepo(this.state.repos.find((repo) => repo.full_name === name));
    };

    render() {
        const {org, repos, error, loading} = this.state;
        const orgs = !org && (loading || error) ? [] : this.props.yourOrgs;
        const orgOptions = orgs.map(({login}) => ({value: login, label: login}));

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
                {error && (
                    <div
                        className='help-text error-text'
                        role='alert'
                    >
                        {error}
                        <button
                            type='button'
                            className='btn btn-link'
                            onClick={this.retry}
                        >
                            {'Retry'}
                        </button>
                    </div>
                )}
                <ReactSelectSetting
                    name={'repo'}
                    label={'Repository'}
                    limitOptions={true}
                    required={true}
                    onChange={this.onChangeForRepo}
                    options={repoOptions}
                    isMulti={false}
                    key={this.state.org}
                    isLoading={loading}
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
