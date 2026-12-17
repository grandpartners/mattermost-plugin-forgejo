// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React, {PureComponent} from 'react';
import PropTypes from 'prop-types';
import {Modal} from 'react-bootstrap';

import ForgejoLabelSelector from '@/components/forgejo_label_selector';
import ForgejoAssigneeSelector from '@/components/forgejo_assignee_selector';
import ForgejoMilestoneSelector from '@/components/forgejo_milestone_selector';
import ForgejoRepoSelector from '@/components/forgejo_repo_selector';
import Validator from '@/components/validator';
import FormButton from '@/components/form_button';
import Input from '@/components/input';
import {getErrorMessage} from '@/utils/user_utils';

const MAX_TITLE_LENGTH = 256;

const initialState = {
    error: null,
    repo: null,
    issueTitle: '',
    issueDescription: '',
    labels: [],
    assignees: [],
    milestone: null,
    showErrors: false,
    issueTitleValid: true,
};

export default function CreateIssueModal(props) {
    if (!props.visible) {
        return null;
    }

    return (
        <CreateIssueForm
            key={props.post?.id || `${props.channelId}:${props.title}`}
            {...props}
        />
    );
}

class CreateIssueForm extends PureComponent {
    static propTypes = {
        submitting: PropTypes.bool.isRequired,
        close: PropTypes.func.isRequired,
        create: PropTypes.func.isRequired,
        post: PropTypes.object,
        title: PropTypes.string,
        channelId: PropTypes.string,
        theme: PropTypes.object.isRequired,
    };

    constructor(props) {
        super(props);
        this.state = {
            ...initialState,
            issueTitle: (props.title || '').slice(0, MAX_TITLE_LENGTH),
            issueDescription: props.post?.message || '',
        };
        this.validator = new Validator();
    }

    componentWillUnmount() {
        this.pending = false;
    }

    handleCreate = async (e) => {
        e.preventDefault();
        if (this.props.submitting || this.pending) {
            return;
        }

        const trimmedTitle = this.state.issueTitle.trim();
        const isValidTitle = trimmedTitle.length !== 0;
        if (!this.validator.validate() || !this.state.repo || !isValidTitle) {
            this.setState({
                issueTitleValid: isValidTitle,
                showErrors: true,
            });
            return;
        }

        const {post} = this.props;
        const postId = post ? post.id : '';

        const issue = {
            title: trimmedTitle,
            body: this.state.issueDescription,
            repo: this.state.repo.name,
            labels: this.state.labels,
            assignees: this.state.assignees,
            milestone: this.state.milestone && this.state.milestone.value,
            post_id: postId,
            channel_id: this.props.channelId,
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
            const error = getErrorMessage(result.error.message) || 'Failed to create the issue. Please try again.';
            this.setState({error});
            return;
        }
        this.props.close();
    };

    handleRepoChange = (repo) => {
        if (repo?.name !== this.state.repo?.name) {
            this.setState({repo, labels: [], assignees: [], milestone: null});
        }
    };

    handleLabelsChange = (labels) => this.setState({labels});

    handleAssigneesChange = (assignees) => this.setState({assignees});

    handleMilestoneChange = (milestone) => this.setState({milestone});

    handleIssueTitleChange = (issueTitle) => this.setState({
        issueTitle,
        issueTitleValid: issueTitle.trim().length !== 0,
    });

    handleIssueDescriptionChange = (issueDescription) =>
        this.setState({issueDescription});

    renderIssueAttributeSelectors = () => {
        if (!this.state.repo || (this.state.repo.permissions && !this.state.repo.permissions.push)) {
            return null;
        }

        return (
            <React.Fragment key={this.state.repo.name}>
                <ForgejoLabelSelector
                    repoName={this.state.repo.name}
                    theme={this.props.theme}
                    selectedLabels={this.state.labels}
                    onChange={this.handleLabelsChange}
                />

                <ForgejoAssigneeSelector
                    repoName={this.state.repo.name}
                    theme={this.props.theme}
                    selectedAssignees={this.state.assignees}
                    onChange={this.handleAssigneesChange}
                />

                <ForgejoMilestoneSelector
                    repoName={this.state.repo.name}
                    theme={this.props.theme}
                    selectedMilestone={this.state.milestone}
                    onChange={this.handleMilestoneChange}
                />
            </React.Fragment>
        );
    };

    render() {
        const theme = this.props.theme;
        const {error} = this.state;
        const style = getStyle(theme);

        const requiredMsg = 'This field is required.';
        let issueTitleValidationError = null;
        if (this.state.showErrors && !this.state.issueTitleValid) {
            issueTitleValidationError = (
                <p
                    className='help-text error-text'
                    style={{marginTop: '8px', marginBottom: '24px'}}
                >
                    <span>{requiredMsg}</span>
                </p>
            );
        }

        let submitError = null;
        if (error) {
            submitError = (
                <p
                    role='alert'
                    className='help-text error-text'
                >
                    <span>{error}</span>
                </p>
            );
        }

        const component = (
            <div>
                <ForgejoRepoSelector
                    channelId={this.props.post?.channel_id || this.props.channelId}
                    onChange={this.handleRepoChange}
                    value={this.state.repo && this.state.repo.name}
                    required={true}
                    theme={theme}
                    addValidate={this.validator.addComponent}
                    removeValidate={this.validator.removeComponent}
                />

                <Input
                    id={'title'}
                    label='Title for the Forgejo Issue'
                    type='input'
                    required={true}
                    maxLength={MAX_TITLE_LENGTH}
                    value={this.state.issueTitle}
                    onChange={this.handleIssueTitleChange}
                />
                {issueTitleValidationError}

                {this.renderIssueAttributeSelectors()}

                <Input
                    id='description'
                    label='Description for the Forgejo Issue'
                    type='textarea'
                    value={this.state.issueDescription}
                    onChange={this.handleIssueDescriptionChange}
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
                    <Modal.Title>{'Create Forgejo Issue'}</Modal.Title>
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
                        {submitError}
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
                            defaultMessage='Submit'
                            savingMessage='Submitting'
                        >
                            {'Submit'}
                        </FormButton>
                    </Modal.Footer>
                </form>
            </Modal>
        );
    }
}

CreateIssueModal.propTypes = {
    ...CreateIssueForm.propTypes,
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
