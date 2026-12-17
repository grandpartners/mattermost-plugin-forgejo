// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

module.exports = (api) => {
    const test = api.env('test');
    return {
        presets: [
            ['@babel/preset-env', {
                targets: test ? {node: 'current'} : {chrome: 66, firefox: 60, edge: 42, safari: 12},
                modules: test ? 'commonjs' : false,
                corejs: 3,
                useBuiltIns: 'usage',
            }],
            ['@babel/preset-react', {runtime: 'automatic'}],
            ['@babel/preset-typescript', {allExtensions: true, isTSX: true}],
        ],
    };
};
