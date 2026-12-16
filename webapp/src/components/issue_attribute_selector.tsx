// Copyright (c) 2018-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React, {PureComponent} from 'react';
import ReactSelect, {OnChangeValue} from 'react-select';

import {Theme} from 'mattermost-redux/selectors/entities/preferences';

import {getStyleForReactSelect} from '@/utils/styles';
import Setting from '@/components/setting';

export type ReactSelectOption<Value = string> = {
    label: string;
    value: Value;
};

export type IssueAttributeSelectorSelection = OnChangeValue<ReactSelectOption, boolean>;

type Props<Value> = {
    inputId?: string;
    isMulti: boolean;
    repoName: string;
    theme: Theme;
    onChange: (selection: OnChangeValue<ReactSelectOption<Value>, boolean>) => void;
    loadOptions: () => Promise<ReactSelectOption<Value>[]>;
    selection: ReactSelectOption<Value> | Value[] | null;
};

type State<Value> = {
    options: ReactSelectOption<Value>[];
    isLoading: boolean;
    error: Error | null;
};

export default class IssueAttributeSelector<Value extends string | number = string> extends PureComponent<Props<Value>, State<Value>> {
    constructor(props: Props<Value>) {
        super(props);

        this.state = {
            options: [],
            isLoading: false,
            error: null,
        };
    }

    componentDidMount() {
        if (this.props.repoName) {
            this.loadOptions();
        }
    }

    componentDidUpdate(prevProps: Props<Value>) {
        if (this.props.repoName && prevProps.repoName !== this.props.repoName) {
            this.loadOptions();
        }
    }

    loadOptions = async () => {
        this.setState({isLoading: true});

        try {
            const options = await this.props.loadOptions();
            this.setState({
                options,
                isLoading: false,
                error: null,
            });
        } catch (err) {
            const error = err instanceof Error ? err : new Error('An unexpected error occurred');
            this.setState({
                error,
                isLoading: false,
            });
        }
    };

    render() {
        let selection: OnChangeValue<ReactSelectOption<Value>, boolean>;
        if (Array.isArray(this.props.selection)) {
            selection = this.props.selection.map((s) => ({label: String(s), value: s}));
        } else {
            selection = this.props.selection;
        }

        const noOptionsMessage = this.props.repoName ? 'No options' : 'Please select a repository first';

        const {theme, inputId, isMulti, onChange} = this.props;

        return (
            <Setting {...this.props}>
                <ReactSelect<ReactSelectOption<Value>, boolean>
                    inputId={inputId}
                    isMulti={isMulti}
                    menuPortalTarget={document.body}
                    menuPlacement='auto'
                    menuPosition='fixed'
                    getOptionValue={(option) => String(option.value)}
                    isClearable={true}
                    placeholder={'Select...'}
                    noOptionsMessage={() => noOptionsMessage}
                    closeMenuOnSelect={!this.props.isMulti}
                    hideSelectedOptions={this.props.isMulti}
                    onChange={onChange}
                    options={this.state.options}
                    value={selection}
                    isLoading={this.state.isLoading}
                    styles={getStyleForReactSelect(theme)}
                />

                {this.state.error && (
                    <p className='alert alert-danger'>
                        <i
                            className='fa fa-warning'
                            title='Warning Icon'
                        />
                        <span> {this.state.error.message}</span>
                    </p>
                )}
            </Setting>
        );
    }
}
