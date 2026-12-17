// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import {connect} from 'react-redux';
import {bindActionCreators} from 'redux';

import {getCurrentChannelId} from 'mattermost-redux/selectors/entities/channels';

import manifest from '@/manifest';

import {getReposByOrg, getOrgs} from '../../actions';

import ForgejoRepoSelector from './forgejo_repo_selector.jsx';

function mapStateToProps(state, ownProps) {
    return {
        yourOrgs: state[`plugins-${manifest.id}`].yourOrgs,
        channelId: ownProps.channelId || getCurrentChannelId(state),
    };
}

function mapDispatchToProps(dispatch) {
    return {
        actions: bindActionCreators(
            {
                getOrgs,
                getReposByOrg,
            },
            dispatch,
        ),
    };
}

export default connect(mapStateToProps, mapDispatchToProps)(ForgejoRepoSelector);
