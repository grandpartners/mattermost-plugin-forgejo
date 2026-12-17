// Copyright (c) 2018-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package plugin

import (
	"fmt"
	"testing"

	"github.com/google/go-github/v54/github"
	"github.com/stretchr/testify/assert"

	"github.com/mattermost/mattermost/server/public/model"
)

func TestSplitMessageByMaxPostSize(t *testing.T) {
	text := "line1\nline2\nline3\n"
	assert.Equal(t, []string{text}, splitMessageByMaxPostSize(text, 100))

	parts := splitMessageByMaxPostSize(text, 6)
	assert.Equal(t, []string{"line1\n", "line2\n", "line3\n"}, parts)

	parts = splitMessageByMaxPostSize("абвгд", 2)
	assert.Equal(t, []string{"аб", "вг", "д"}, parts)
}

func TestSplitMessageWithPrefix(t *testing.T) {
	parts := splitMessageWithPrefix("first\nsecond", 30)
	assert.Equal(t, []string{"first\nsecond"}, parts)

	parts = splitMessageWithPrefix("first\nsecond", 10)
	assert.Equal(t, []string{"first\n", "second"}, parts)

	parts = splitMessageWithPrefix("first long line\nsecond long line\nthird long line", 37)
	assert.Equal(t, []string{"(part 1/3)\nfirst long line\n", "(part 2/3)\nsecond long line\n", "(part 3/3)\nthird long line"}, parts)
}

func TestParseGitHubUsernameFromText(t *testing.T) {
	tcs := []struct {
		Text     string
		Expected []string
	}{
		{Text: "@jwilander", Expected: []string{"jwilander"}},
		{Text: "@jwilander.", Expected: []string{"jwilander"}},
		{Text: ".@jwilander", Expected: []string{"jwilander"}},
		{Text: " @jwilander ", Expected: []string{"jwilander"}},
		{Text: "@1jwilander", Expected: []string{"1jwilander"}},
		{Text: "@j", Expected: []string{"j"}},
		{Text: "@", Expected: []string{}},
		{Text: "", Expected: []string{}},
		{Text: "jwilander", Expected: []string{}},
		{Text: "@jwilander-", Expected: []string{}},
		{Text: "@-jwilander", Expected: []string{}},
		{Text: "@jwil--ander", Expected: []string{}},
		{Text: "@jwilander @jwilander2", Expected: []string{"jwilander", "jwilander2"}},
		{Text: "@jwilander2 @jwilander", Expected: []string{"jwilander2", "jwilander"}},
		{Text: "Hey @jwilander and @jwilander2!", Expected: []string{"jwilander", "jwilander2"}},
		{Text: "@jwilander @jwilan--der2", Expected: []string{"jwilander"}},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, parseGitHubUsernamesFromText(tc.Text))
	}
}

func TestFixGithubNotificationSubjectURL(t *testing.T) {
	tcs := []struct {
		Text     string
		Expected string
		IssueNum string
	}{
		{Text: "https://code.syn.st/api/v1/repos/jwilander/mattermost-webapp/issues/123", Expected: "https://code.syn.st/jwilander/mattermost-webapp/issues/123"},
		{Text: "https://code.syn.st/api/v1/repos/jwilander/mattermost-webapp/pulls/123", Expected: "https://code.syn.st/jwilander/mattermost-webapp/pull/123"},
		{Text: "https://enterprise.code.syn.st/api/v1/jwilander/mattermost-webapp/issues/123", Expected: "https://enterprise.code.syn.st/jwilander/mattermost-webapp/issues/123"},
		{Text: "https://enterprise.code.syn.st/api/v1/jwilander/mattermost-webapp/pull/123", Expected: "https://enterprise.code.syn.st/jwilander/mattermost-webapp/pull/123"},
		{Text: "https://code.syn.st/api/v1/repos/mattermost/mattermost-server/commits/cc6c385d3e8903546fc6fc856bf468ad09b70913", Expected: "https://code.syn.st/mattermost/mattermost-server/commit/cc6c385d3e8903546fc6fc856bf468ad09b70913"},
		{Text: "https://code.syn.st/api/v1/repos/user/rate_my_cakes/issues/comments/655139214", Expected: "https://code.syn.st/user/rate_my_cakes/issues/4#issuecomment-655139214", IssueNum: "4"},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, fixGithubNotificationSubjectURL(tc.Text, tc.IssueNum))
	}
}

func TestParseOwnerAndRepo(t *testing.T) {
	tcs := []struct {
		Full          string
		BaseURL       string
		ExpectedOwner string
		ExpectedRepo  string
	}{
		{Full: "mattermost", BaseURL: "", ExpectedOwner: "mattermost", ExpectedRepo: ""},
		{Full: "mattermost", BaseURL: "https://forgejo.com/", ExpectedOwner: "mattermost", ExpectedRepo: ""},
		{Full: "https://example.org/mattermost", BaseURL: "https://example.org/", ExpectedOwner: "mattermost", ExpectedRepo: ""},
		{Full: "https://forgejo.com/mattermost", BaseURL: "https://forgejo.com/", ExpectedOwner: "mattermost", ExpectedRepo: ""},
		{Full: "mattermost/mattermost-server", BaseURL: "", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost-server"},
		{Full: "mattermost/mattermost-server", BaseURL: "https://forgejo.com/", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost-server"},
		{Full: "https://example.org/mattermost/mattermost-server", BaseURL: "https://example.org/", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost-server"},
		{Full: "https://forgejo.com/mattermost/mattermost-server", BaseURL: "https://forgejo.com/", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost-server"},
		{Full: "", BaseURL: "", ExpectedOwner: "", ExpectedRepo: ""},
		{Full: "mattermost/mattermost/invalid_repo_url", BaseURL: "", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost"},
		{Full: "https://forgejo.com/mattermost/mattermost/invalid_repo_url", BaseURL: "https://forgejo.com/", ExpectedOwner: "mattermost", ExpectedRepo: "mattermost"},
	}

	for i, tc := range tcs {
		t.Run(fmt.Sprintf("%v", i), func(t *testing.T) {
			owner, repo := parseOwnerAndRepo(tc.Full, tc.BaseURL)

			assert.Equal(t, tc.ExpectedOwner, owner)
			assert.Equal(t, tc.ExpectedRepo, repo)
		})
	}
}

func TestIsFlag(t *testing.T) {
	tcs := []struct {
		Text     string
		Expected bool
	}{
		{Text: "--test-flag", Expected: true},
		{Text: "--testFlag", Expected: true},
		{Text: "test-no-flag", Expected: false},
		{Text: "testNoFlag", Expected: false},
		{Text: "test no flag", Expected: false},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, isFlag(tc.Text))
	}
}

func TestParseFlag(t *testing.T) {
	tcs := []struct {
		Text     string
		Expected string
	}{
		{Text: "--test-flag", Expected: "test-flag"},
		{Text: "--testFlag", Expected: "testFlag"},
		{Text: "testNoFlag", Expected: "testNoFlag"},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, parseFlag(tc.Text))
	}
}

func TestContainsValue(t *testing.T) {
	tcs := []struct {
		List     []string
		Value    string
		Expected bool
	}{
		{List: []string{"value1", "value2"}, Value: "value1", Expected: true},
		{List: []string{}, Value: "value1", Expected: false},
		{List: []string{"value1", "value2"}, Value: "value2", Expected: true},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, containsValue(tc.List, tc.Value))
	}
}

func TestGetLineNumbers(t *testing.T) {
	tcs := []struct {
		input      string
		start, end int
	}{
		{
			input: "L19",
			start: 16,
			end:   22,
		}, {
			input: "L19-L23",
			start: 19,
			end:   23,
		}, {
			input: "L23-L19",
			start: -1,
			end:   -1,
		}, {
			input: "L",
			start: -1,
			end:   -1,
		}, {
			input: "bad",
			start: -1,
			end:   -1,
		}, {
			input: "L99-",
			start: 99,
			end:   -1,
		}, {
			input: "L2",
			start: 0,
			end:   5,
		},
	}
	for _, tc := range tcs {
		start, end := getLineNumbers(tc.input)
		assert.Equalf(t, tc.start, start, "unexpected start index for getLineNumbers(%q)", tc.input)
		assert.Equalf(t, tc.end, end, "unexpected end index for getLineNumbers(%q)", tc.input)
	}
}

func TestInsideLink(t *testing.T) {
	tcs := []struct {
		input    string
		index    int
		expected bool
	}{
		{
			input:    "[text](link)",
			index:    7,
			expected: true,
		}, {
			input:    "[text]( link space)",
			index:    8,
			expected: true,
		}, {
			input:    "text](link",
			index:    6,
			expected: true,
		}, {
			input:    "text] (link)",
			index:    7,
			expected: false,
		}, {
			input:    "text](link)",
			index:    6,
			expected: true,
		}, {
			input:    "link",
			index:    0,
			expected: false,
		}, {
			input:    " (link)",
			index:    2,
			expected: false,
		},
	}

	for _, tc := range tcs {
		assert.Equalf(t, tc.expected, isInsideLink(tc.input, tc.index), "unexpected result for isInsideLink(%q, %d)", tc.input, tc.index)
	}
}

func TestGetToDoDisplayText(t *testing.T) {
	type input struct {
		title      string
		url        string
		notifType  string
		repository *github.Repository
	}
	tcs := []struct {
		name string
		in   input
		want string
	}{
		{
			name: "title shorter than threshold, single-word repo name & empty notification type",
			in: input{
				"Issue title with less than 80 characters",
				"https://forgejo.com/mattermost/repo/issues/42",
				"",
				nil,
			},
			want: "* [mattermost/repo](https://forgejo.com/mattermost/repo) [Issue title with less than 80 characters](https://forgejo.com/mattermost/repo/issues/42)\n",
		},
		{
			name: "title longer than threshold, multi-word repo name & Issue notification type",
			in: input{
				"This is an issue title which has with more than 80 characters and is completely random",
				"https://forgejo.com/mattermost/mattermost-plugin-github/issues/42",
				"Issue",
				nil,
			},
			want: "* [mattermost/...github](https://forgejo.com/mattermost/mattermost-plugin-github) Issue [This is an issue title which has with more than 80...](https://forgejo.com/mattermost/mattermost-plugin-github/issues/42)\n",
		},
		{
			name: "discussion without a URL, repository provided",
			in: input{
				"Test discussion title!",
				"",
				"Discussion",
				&github.Repository{
					HTMLURL: model.NewPointer("https://forgejo.com/mattermost/mattermost-plugin-github"),
					Owner: &github.User{
						Login: model.NewPointer("mattermost"),
					},
					Name: model.NewPointer("mattermost-plugin-github"),
				},
			},
			want: "* [mattermost/...github](https://forgejo.com/mattermost/mattermost-plugin-github) Discussion Test discussion title!\n",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			var repo *FRepository
			if tc.in.repository != nil {
				repo = &FRepository{
					Owner:   &FUser{Login: tc.in.repository.Owner.Login},
					HTMLURL: tc.in.repository.HTMLURL,
					Name:    tc.in.repository.Name,
				}
			}

			got := getToDoDisplayText("https://forgejo.com/", tc.in.title, tc.in.url, tc.in.notifType, repo)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLastN(t *testing.T) {
	tcs := []struct {
		Text     string
		N        int
		Expected string
	}{
		{Text: "", N: -99, Expected: ""},
		{Text: "", N: -1, Expected: ""},
		{Text: "", N: 0, Expected: ""},
		{Text: "", N: 1, Expected: ""},
		{Text: "", N: 99, Expected: ""},
		{Text: "abcdef", N: 4, Expected: "**cdef"},
		{Text: "abcdefghi", N: 2, Expected: "***hi"},
		{Text: "abcdefghi", N: 0, Expected: "***"},
		{Text: "abcdefghi", N: 99, Expected: "abcdefghi"},
	}

	for _, tc := range tcs {
		assert.Equal(t, tc.Expected, lastN(tc.Text, tc.N))
	}
}
