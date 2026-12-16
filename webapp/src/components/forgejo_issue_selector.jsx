// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React, {PureComponent} from 'react';
import PropTypes from 'prop-types';

import debounce from 'debounce-promise';
import AsyncSelect from 'react-select/async';

import {getStyleForReactSelect} from '@/utils/styles';
import Client from '@/client';

const searchDebounceDelay = 400;

export default class ForgejoIssueSelector extends PureComponent {
    static propTypes = {
        required: PropTypes.bool,
        theme: PropTypes.object.isRequired,
        onChange: PropTypes.func.isRequired,
        error: PropTypes.string,
    };

    state = {error: null};

    searchIssues = (text) => {
        const textEncoded = encodeURIComponent(text.trim().replace(/"/g, '\\"'));

        this.setState({error: null});
        return Client.searchIssues(textEncoded).then((data) => {
            if (!Array.isArray(data)) {
                return [];
            }
            return data.map((item) => {
                const repoParts = item.repository_url.split('/');
                let prefix = '';
                if (repoParts.length >= 2) {
                    prefix = repoParts[repoParts.length - 2] + '/' + repoParts[repoParts.length - 1] + ', ';
                }
                return ({value: item, label: prefix + '#' + item.number + ': ' + item.title, isDisabled: item.locked});
            });
        }).catch((e) => {
            this.setState({error: e});
            return [];
        });
    };

    debouncedSearchIssues = debounce(this.searchIssues, searchDebounceDelay);

    onChange = (e) => {
        const value = e ? e.value : null;
        this.props.onChange(value);
    }

    render() {
        const {error} = this.props;
        const requiredStar = (
            <span
                className={'error-text'}
                style={{marginLeft: '3px'}}
            >
                {'*'}
            </span>
        );

        let issueError = null;
        if (error) {
            issueError = (
                <p
                    role='alert'
                    className='help-text error-text'
                >
                    <span>{error}</span>
                </p>
            );
        }

        const serverError = this.state.error;
        let errComponent;
        if (this.state.error) {
            errComponent = (
                <p className='alert alert-danger'>
                    <i
                        className='fa fa-warning'
                        title='Warning Icon'
                    />
                    <span>{serverError.toString()}</span>
                </p>
            );
        }

        return (
            <div className={'form-group margin-bottom x3'}>
                {errComponent}
                <label
                    className={'control-label'}
                    htmlFor={'issue'}
                >
                    {'Forgejo Issue'}
                </label>
                {this.props.required && requiredStar}
                <AsyncSelect
                    inputId='issue'
                    placeholder={'Search for issues containing text...'}
                    onChange={this.onChange}
                    required={true}
                    isMulti={false}
                    isClearable={true}
                    defaultOptions={true}
                    loadOptions={this.debouncedSearchIssues}
                    menuPortalTarget={document.body}
                    menuPlacement='auto'
                    menuPosition='fixed'
                    styles={getStyleForReactSelect(this.props.theme)}
                />
                {issueError}
                <div className={'help-text'}>
                    {'Returns issues sorted by most recently updated.'} <br/>
                </div>
            </div>
        );
    }
}
