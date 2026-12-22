// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React, {PureComponent} from 'react';
import PropTypes from 'prop-types';
import {Modal} from 'react-bootstrap';

import FormButton from '@/components/form_button';
import Input from '@/components/input';

import ForgejoIssueSelector from '@/components/forgejo_issue_selector';
import {getErrorMessage} from '@/utils/user_utils';

const initialState = {
    issueValue: null,
    error: null,
};

export default function AttachIssueModal(props) {
    if (!props.visible || !props.post) {
        return null;
    }

    return (
        <AttachIssueForm
            key={props.post.id}
            {...props}
        />
    );
}

class AttachIssueForm extends PureComponent {
    static propTypes = {
        submitting: PropTypes.bool.isRequired,
        close: PropTypes.func.isRequired,
        create: PropTypes.func.isRequired,
        post: PropTypes.object,
        theme: PropTypes.object.isRequired,
    };

    constructor(props) {
        super(props);
        this.state = initialState;
    }

    componentWillUnmount() {
        this.pending = false;
    }

    handleCreate = async (e) => {
        e.preventDefault();
        if (this.props.submitting || this.pending) {
            return;
        }

        if (!this.state.issueValue || this.state.issueValue.locked) {
            return;
        }

        const number = this.state.issueValue.number;
        const repoUrl = this.state.issueValue.repository_url;
        const repoUrlParts = repoUrl.split('/');
        const repo = repoUrlParts.pop();
        const owner = repoUrlParts.pop();

        const issue = {
            owner,
            repo,
            number,
            comment: this.props.post.message,
            post_id: this.props.post.id,
        };

        this.pending = true;
        this.setState({error: null});
        let result;
        try {
            result = await this.props.create(issue);
        } catch (error) {
            result = {error};
        }

        // The user may have closed this form while the request was in flight.
        if (!this.pending) {
            return;
        }
        this.pending = false;
        if (result.error) {
            const error = getErrorMessage(result.error.message) || 'Failed to attach the comment. Please try again.';
            this.setState({error});
            return;
        }
        this.props.close();
    };

    handleIssueValueChange = (newValue) => {
        this.setState({
            issueValue: newValue,
        });
    };

    render() {
        const {theme} = this.props;
        const {error} = this.state;
        const style = getStyle(theme);

        const component = (
            <div>
                <ForgejoIssueSelector
                    onChange={this.handleIssueValueChange}
                    required={true}
                    theme={theme}
                    error={error}
                />
                <Input
                    id='message'
                    label='Message Attached to Forgejo Issue'
                    type='textarea'
                    value={this.props.post.message}
                    readOnly={true}
                />
            </div>
        );

        return (
            <Modal
                dialogClassName='modal--scroll'
                show={true}
                onHide={this.props.close}
                bsSize='large'
                backdrop='static'
            >
                <Modal.Header closeButton={true}>
                    <Modal.Title>
                        {'Attach Message to Forgejo Issue'}
                    </Modal.Title>
                </Modal.Header>
                <form
                    noValidate={true}
                    role='form'
                    onSubmit={this.handleCreate}
                >
                    <Modal.Body style={style.modal}>
                        {component}
                    </Modal.Body>
                    <Modal.Footer>
                        <FormButton
                            type='button'
                            btnClass='btn-link'
                            defaultMessage='Cancel'
                            onClick={this.props.close}
                        />
                        <FormButton
                            type='submit'
                            btnClass='btn btn-primary'
                            saving={this.props.submitting}
                            disabled={!this.state.issueValue}
                            defaultMessage='Attach'
                            savingMessage='Attaching'
                        >
                            {'Attach'}
                        </FormButton>
                    </Modal.Footer>
                </form>
            </Modal>
        );
    }
}

AttachIssueModal.propTypes = {
    ...AttachIssueForm.propTypes,
    visible: PropTypes.bool.isRequired,
};

const getStyle = (theme) => ({
    modal: {
        padding: '2em 2em 3em',
        color: theme.centerChannelColor,
        backgroundColor: theme.centerChannelBg,
    },
    descriptionArea: {
        height: 'auto',
        width: '100%',
        color: '#000',
    },
});
