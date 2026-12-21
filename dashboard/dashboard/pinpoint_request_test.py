# Copyright 2017 The Chromium Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
# pylint: disable=too-many-lines

from __future__ import print_function
from __future__ import division
from __future__ import absolute_import

from flask import Flask
import itertools
import json
import os

from google.appengine.api import oauth
from google.appengine.api import users
import six
from unittest import mock
import webtest

from dashboard import pinpoint_request
from dashboard.api import api_auth
from dashboard.common import namespaced_stored_object
from dashboard.common import testing_common
from dashboard.common import utils
from dashboard.models import anomaly
from dashboard.models import anomaly_config
from dashboard.models import graph_data
from dashboard.services import pinpoint_service


_DEFAULT_START_COMMIT = 'abcd1234'
_DEFAULT_END_COMMENT = 'efgh5678'
_DEFAULT_TEST_ARGS = ''
_DEFAULT_BUG_ID = 1
_DEFAULT_PIN = ''
_DEFAULT_BISECT_MODE = 'performance'

flask_app = Flask(__name__)


@flask_app.route('/pinpoint/new/bisect', methods=['POST'])
def PinpointNewBisectPost():
  return pinpoint_request.PinpointNewBisectPost()


@flask_app.route('/pinpoint/new/perf_try', methods=['POST'])
def PinpointNewPerfTryPost():
  return pinpoint_request.PinpointNewPerfTryPost()


@flask_app.route('/pinpoint/new/prefill', methods=['POST'])
def PinpointNewPrefillPost():
  return pinpoint_request.PinpointNewPrefillPost()


def GenerateTryRequestParams(params):
  if 'start_commit' not in params:
    params['start_commit'] = _DEFAULT_START_COMMIT
  if 'end_commit' not in params:
    params['end_commit'] = _DEFAULT_END_COMMENT
  if 'extra_test_args' not in params:
    params['extra_test_args'] = _DEFAULT_TEST_ARGS

  return params


def GenerateBisectRequestParams(params):
  if 'start_commit' not in params:
    params['start_commit'] = _DEFAULT_START_COMMIT
  if 'end_commit' not in params:
    params['end_commit'] = _DEFAULT_END_COMMENT
  if 'bisect_mode' not in params:
    params['bisect_mode'] = _DEFAULT_BISECT_MODE
  if 'pin' not in params:
    params['pin'] = _DEFAULT_PIN
  if 'bug_id' not in params:
    params['bug_id'] = _DEFAULT_BUG_ID

  return params


class PinpointNewPrefillRequestHandlerTest(testing_common.TestCase):

  def setUp(self):
    super().setUp()
    self.testapp = webtest.TestApp(flask_app)

  def testPost_UsesUnescapedStoryName(self):
    t = graph_data.TestMetadata(id='M/B/S/foo', unescaped_story_name='foo:bar')
    t.put()
    response = self.testapp.post('/pinpoint/new/prefill',
                                 {'test_path': 'M/B/S/foo'})
    self.assertEqual({'story_filter': 'foo:bar'}, json.loads(response.body))

  def testPost_InvalidTestPath(self):
    response = self.testapp.post('/pinpoint/new/prefill',
                                 {'test_path': 'invalid/test/path'},
                                 expect_errors=True)
    self.assertEqual(response.status_int, 400)
    self.assertEqual({'error': 'Failed to get test for invalid/test/path'},
                     json.loads(response.body))


class PinpointNewPerfTryRequestHandlerTest(testing_common.TestCase):

  def setUp(self):
    super().setUp()
    self.testapp = webtest.TestApp(flask_app)

    self.SetCurrentUser('foo@chromium.org')

    namespaced_stored_object.Set('repositories', {
        'chromium': {
            'some': 'params'
        },
        'v8': {
            'more': 'params'
        }
    })

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=False))
  def testPost_NotSheriff(self):
    response = self.testapp.post('/pinpoint/new/perf_try', expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual({u'error': u'User "foo@chromium.org" not authorized.'},
                     json.loads(response.body))

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(
          side_effect=lambda email='': email == 'sheriff@google.com'))
  def testPost_Unauthenticated_Returns401(self):
    self.UnsetCurrentUser()
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'required',
        'user': 'sheriff@google.com',
    })
    response = self.testapp.post(
        '/pinpoint/new/perf_try', params=params, expect_errors=True)
    self.assertEqual(response.status_int, 401)
    self.assertEqual({'error': 'User not authenticated.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'GetEmail',
      mock.MagicMock(side_effect=oauth.OAuthRequestError('invalid token')))
  def testPost_InvalidOAuthToken_Returns401(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'required',
    })
    response = self.testapp.post(
        '/pinpoint/new/perf_try', params=params, expect_errors=True)
    self.assertEqual(response.status_int, 401)
    self.assertEqual({'error': 'User not authenticated.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(
          side_effect=lambda email='': email == 'sheriff@google.com'))
  def testPost_UnauthorizedCallerWithSheriffUserParam_Returns403(self):
    self.SetCurrentUser('other@example.com')
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'required',
        'user': 'sheriff@google.com',
    })
    response = self.testapp.post(
        '/pinpoint/new/perf_try', params=params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual({'error': 'User "other@example.com" not authorized.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IgnoresUserParam(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'required',
        'user': 'other@chromium.org',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)
    self.assertEqual('foo@chromium.org', results['user'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_NoStoryFilter(self):
    params = GenerateTryRequestParams(
        {'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo'})
    response = self.testapp.post('/pinpoint/new/perf_try', params=params, expect_errors=True)
    self.assertEqual(response.status_int, 400)
    self.assertEqual({u'error': u'Story is required.'},
                     json.loads(response.body))

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(pinpoint_request, 'PinpointParamsFromPerfTryParams',
                     mock.MagicMock(return_value={'test': 'result'}))
  def testPost_Succeeds(self, mock_pinpoint):
    mock_pinpoint.return_value = {'foo': 'bar'}
    self.SetCurrentUser('foo@chromium.org')
    params = {'a': 'b', 'c': 'd'}
    response = self.testapp.post('/pinpoint/new/perf_try', params)

    expected_args = mock.call({'test': 'result'})
    self.assertEqual([expected_args], mock_pinpoint.call_args_list)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual({'foo': 'bar'}, json.loads(response.body))

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_StoryFilterSet(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'story_filter': 'story',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('story', results['story'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_ComparisonMode_Try(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('try', results['comparison_mode'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=False))
  def testPinpointParams_InvalidSheriff_RaisesError(self):
    params = {
        'test_path': 'ChromiumPerf/foo/blah/foo',
        'story_filter': 'required',
    }
    with self.assertRaises(pinpoint_request.InvalidParamsError):
      pinpoint_request.PinpointParamsFromPerfTryParams(params)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_VRTests(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/xr.static.foo/foo',
        'extra_test_args': json.dumps(['--extra-trace-args', 'abc,123,foo']),
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('vr_perf_tests', results['target'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_Telemetry(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'extra_test_args': json.dumps(['--extra-trace-args', 'abc,123,foo']),
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('mac', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('performance_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['base_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual(['--extra-trace-args', 'abc,123,foo'],
                     json.loads(results['extra_test_args']))

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_WebviewTelemetry(self):
    params = GenerateTryRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'story_filter':
            'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('Android Nexus5X WebView Perf', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('performance_webview_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['base_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_LacrosEve(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/lacros-eve-perf/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('lacros-eve-perf', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('performance_test_suite_eve', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['base_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_FuchsiaPerf_WebEngine(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/fuchsia-perf-fyi/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('fuchsia-perf-fyi', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('performance_web_engine_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['base_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  def testPinpointParams_ConvertsCommitsToGitHashes(self):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'start_commit': '1234',
        'end_commit': '5678',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('abcd', results['base_git_hash'])
    self.assertEqual('abcd', results['end_git_hash'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering')
  def testPinpointParams_SkipsConvertingHashes(self, mock_crrev):
    params = GenerateTryRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('abcd1234', results['base_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertFalse(mock_crrev.called)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering')
  def testPinpointParams_V8(self, mock_crrev):
    mock_crrev.return_value = {'git_sha': 'acbd'}
    params = GenerateTryRequestParams({
        'test_path': 'internal.client.v8/Pixel2/v8/JSTests/Array/Total',
        'start_commit': '1234',
        'end_commit': '5678',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromPerfTryParams(params)

    self.assertEqual('', results['target'])
    mock_crrev.assert_any_call(
        number='1234',
        numbering_identifier='refs/heads/main',
        numbering_type='COMMIT_POSITION',
        project='chromium',
        repo='v8/v8')


@mock.patch.object(pinpoint_request, 'FindMagnitudeBetweenCommits',
                   mock.MagicMock(return_value=None))
class PinpointNewBisectRequestHandlerTest(testing_common.TestCase):

  def setUp(self):
    super().setUp()
    self.testapp = webtest.TestApp(flask_app)

    self.SetCurrentUser('foo@chromium.org')

    namespaced_stored_object.Set('repositories', {
        'chromium': {
            'some': 'params'
        },
        'v8': {
            'more': 'params'
        }
    })

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=False))
  def testPost_NotSheriff(self):
    response = self.testapp.post('/pinpoint/new/bisect', expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual({u'error': u'User "foo@chromium.org" not authorized.'},
                     json.loads(response.body))

  def _AddBisectTestMetadata(self):
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'system_health': {
                                'foo': {}
                            }})
    return GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'foo',
    })

  def _AssertUserDelegationLog(self, logs, requester, user, enforced):
    expected = ('[UserDelegation] endpoint=/pinpoint/new/bisect '
                'check=requester_not_allowed_to_delegate requester=%s user=%s '
                'enforced=%s' % (requester, user, enforced))
    self.assertTrue(
        any(line.endswith(expected) for line in logs.output), logs.output)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(
          side_effect=lambda email='': email == 'sheriff@google.com'))
  def testPost_Unauthenticated_Returns401(self):
    self.UnsetCurrentUser()
    params = self._AddBisectTestMetadata()
    params['user'] = 'sheriff@google.com'
    response = self.testapp.post(
        '/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 401)
    self.assertEqual({'error': 'User not authenticated.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      oauth, 'get_current_user',
      mock.MagicMock(side_effect=oauth.OAuthRequestError('invalid token')))
  def testPost_InvalidOAuthToken_Returns401(self):
    self.UnsetCurrentUser()
    params = self._AddBisectTestMetadata()
    environ_patch = {
        'PATH_INFO': '/pinpoint/new/bisect',
        'HTTP_AUTHORIZATION': 'Bearer invalid',
    }
    with mock.patch.dict(os.environ, environ_patch):
      response = self.testapp.post(
          '/pinpoint/new/bisect',
          params,
          extra_environ=environ_patch,
          expect_errors=True)
    self.assertEqual(response.status_int, 401)
    self.assertEqual({'error': 'User not authenticated.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(
          side_effect=lambda email='': email == 'sheriff@google.com'))
  def testPost_UnauthorizedCallerWithSheriffUserParam_Returns403(self):
    self.SetCurrentUser('other@example.com')
    params = self._AddBisectTestMetadata()
    params['user'] = 'sheriff@google.com'
    response = self.testapp.post(
        '/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual({'error': 'User "other@example.com" not authorized.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_SameUserDifferentCase_NoDelegation(self):
    params = self._AddBisectTestMetadata()
    params['user'] = ' FOO@chromium.org '
    results = pinpoint_request.PinpointParamsFromBisectParams(params)
    self.assertEqual('foo@chromium.org', results['user'])
    utils.IsAllowedToDelegate.assert_not_called()

  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_SameUserDifferentCase_Succeeds(self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    params = self._AddBisectTestMetadata()
    params['user'] = ' FOO@chromium.org '
    response = self.testapp.post('/pinpoint/new/bisect', params)
    self.assertEqual(response.status_int, 200)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual('foo@chromium.org', mock_pinpoint.call_args[0][0]['user'])
    utils.IsAllowedToDelegate.assert_not_called()

  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_WhitespaceUserParam_UsesCaller(self):
    params = self._AddBisectTestMetadata()
    params['user'] = '   '
    results = pinpoint_request.PinpointParamsFromBisectParams(params)
    self.assertEqual('foo@chromium.org', results['user'])
    utils.IsAllowedToDelegate.assert_not_called()

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_RepeatedUserParam_Returns400(self):
    params = list(self._AddBisectTestMetadata().items())
    params += [('user', 'a@chromium.org'), ('user', 'b@chromium.org')]
    response = self.testapp.post(
        '/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 400)
    self.assertIn('error', json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_QueryAndFormUserParams_Returns400(self):
    params = self._AddBisectTestMetadata()
    params['user'] = 'b@chromium.org'
    response = self.testapp.post(
        '/pinpoint/new/bisect?user=a@chromium.org', params, expect_errors=True)
    self.assertEqual(response.status_int, 400)
    self.assertIn('error', json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_NonStringUserParam_RaisesError(self):
    params = self._AddBisectTestMetadata()
    params['user'] = ['a@chromium.org', 'b@chromium.org']
    with self.assertRaises(pinpoint_request.InvalidParamsError):
      pinpoint_request.PinpointParamsFromBisectParams(params)

  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_OAuthServiceAccount_DelegatedUserStripped(self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(
        users.User('perf-sa@skia-infra-corp.iam.gserviceaccount.com'))
    params = self._AddBisectTestMetadata()
    params['user'] = ' Alice@Google.com '
    response = self.Post('/pinpoint/new/bisect', params)
    self.assertEqual(response.status_int, 200)
    self.assertEqual('Alice@Google.com', mock_pinpoint.call_args[0][0]['user'])

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_OAuthNonServiceAccount_DisallowedClientId_Returns403(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User('alice@google.com'))
    self.SetCurrentClientIdOAuth('unlisted-client-id')
    params = self._AddBisectTestMetadata()
    response = self.Post('/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual({'error': 'OAuth client not authorized.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_OAuthNonServiceAccount_AllowlistedClientId_Succeeds(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User('alice@google.com'))
    self.SetCurrentClientIdOAuth(api_auth.OAUTH_CLIENT_ID_ALLOWLIST[0])
    params = self._AddBisectTestMetadata()
    response = self.Post('/pinpoint/new/bisect', params)
    self.assertEqual(response.status_int, 200)
    self.assertEqual('alice@google.com',
                     pinpoint_service.NewJob.call_args[0][0]['user'])

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_OAuthAccessTokenQueryParam_DisallowedClientId_Returns403(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User('alice@google.com'))
    self.SetCurrentClientIdOAuth('unlisted-client-id')
    params = self._AddBisectTestMetadata()
    environ_patch = {'PATH_INFO': '/pinpoint/new/bisect'}
    with mock.patch.dict(os.environ, environ_patch):
      os.environ.pop('HTTP_AUTHORIZATION', None)
      with self.assertLogs(level='INFO') as logs:
        response = self.testapp.post(
            '/pinpoint/new/bisect?access_token=sample-token-value',
            params,
            extra_environ=environ_patch,
            expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertFalse(pinpoint_service.NewJob.called)
    self.assertFalse(
        any('sample-token-value' in line for line in logs.output), logs.output)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_OAuthAccessTokenQueryParam_RedactedInInfoLogs(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User('alice@google.com'))
    self.SetCurrentClientIdOAuth(api_auth.OAUTH_CLIENT_ID_ALLOWLIST[0])
    params = self._AddBisectTestMetadata()
    environ_patch = {'PATH_INFO': '/pinpoint/new/bisect'}
    with mock.patch.dict(os.environ, environ_patch):
      os.environ.pop('HTTP_AUTHORIZATION', None)
      with self.assertLogs(level='INFO') as logs:
        response = self.testapp.post(
            '/pinpoint/new/bisect?access_token=sample-token-value',
            params,
            extra_environ=environ_patch)
    self.assertEqual(response.status_int, 200)
    self.assertTrue(
        any('[REDACTED]' in line for line in logs.output), logs.output)
    self.assertFalse(
        any('sample-token-value' in line for line in logs.output), logs.output)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=True))
  def testPost_DelegatedUser_RealSheriffDomainValidation(self):
    testing_common.SetSheriffDomains(['google.com'])
    self.SetCurrentUser('caller@google.com')
    params = self._AddBisectTestMetadata()

    for invalid_user in ('@google.com', 'a@b@google.com',
                         'foo\nbar@google.com'):
      bad_params = dict(params)
      bad_params['user'] = invalid_user
      response = self.testapp.post(
          '/pinpoint/new/bisect', bad_params, expect_errors=True)
      self.assertEqual(response.status_int, 400, invalid_user)
      self.assertEqual({'error': 'User must be a valid email address.'},
                       json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

    valid_params = dict(params)
    valid_params['user'] = 'Alice@Google.com'
    response = self.testapp.post('/pinpoint/new/bisect', valid_params)
    self.assertEqual(response.status_int, 200)
    self.assertEqual('Alice@Google.com',
                     pinpoint_service.NewJob.call_args[0][0]['user'])

  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(side_effect=lambda email='': email == 'foo@chromium.org'))
  def testPost_DelegatedUserNotAuthorized_Returns403(self, mock_pinpoint):
    params = self._AddBisectTestMetadata()
    params['user'] = 'user<sample>@example.com'
    response = self.testapp.post(
        '/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual({'error': 'Delegated user not authorized.'},
                     json.loads(response.body))
    self.assertNotIn(b'user<sample>', response.body)
    self.assertNotIn(b'example.com', response.body)
    self.assertFalse(mock_pinpoint.called)

  @mock.patch.object(pinpoint_request, '_ENFORCE_USER_DELEGATION', False)
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_DelegationNotAllowed_CookieHuman_Returns403(self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    params = self._AddBisectTestMetadata()
    params['user'] = 'bar@chromium.org'
    with self.assertLogs(level='WARNING') as logs:
      response = self.testapp.post(
          '/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertIn('error', json.loads(response.body))
    self._AssertUserDelegationLog(logs, 'foo@chromium.org', 'bar@chromium.org',
                                  True)
    self.assertFalse(mock_pinpoint.called)

  @mock.patch.object(pinpoint_request, '_ENFORCE_USER_DELEGATION', False)
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_DelegationNotAllowed_OAuthNonServiceAccount_Returns403(
      self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User('alice@google.com'))
    self.SetCurrentClientIdOAuth(api_auth.OAUTH_CLIENT_ID_ALLOWLIST[0])
    params = self._AddBisectTestMetadata()
    params['user'] = 'bar@chromium.org'
    with self.assertLogs(level='WARNING') as logs:
      response = self.Post('/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertIn('error', json.loads(response.body))
    self._AssertUserDelegationLog(logs, 'alice@google.com', 'bar@chromium.org',
                                  True)
    self.assertFalse(mock_pinpoint.called)

  @mock.patch.object(pinpoint_request, '_ENFORCE_USER_DELEGATION', True)
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_DelegationNotAllowed_ServiceAccount_Enforced_Returns403(
      self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    sa = 'perf-sa@skia-infra-corp.iam.gserviceaccount.com'
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User(sa))
    params = self._AddBisectTestMetadata()
    params['user'] = 'bar@chromium.org'
    with self.assertLogs(level='WARNING') as logs:
      response = self.Post('/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertIn('error', json.loads(response.body))
    self._AssertUserDelegationLog(logs, sa, 'bar@chromium.org', True)
    self.assertFalse(mock_pinpoint.called)

  @mock.patch.object(pinpoint_request, '_ENFORCE_USER_DELEGATION', False)
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=False))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_DelegationNotAllowed_ServiceAccount_NotEnforced_LogsWarning(
      self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    for sa in ('perf-sa@skia-infra-corp.iam.gserviceaccount.com',
               'perf-sa@SKIA-INFRA-CORP.IAM.GSERVICEACCOUNT.COM'):
      self.UnsetCurrentUser()
      self.SetCurrentUserOAuth(users.User(sa))
      params = self._AddBisectTestMetadata()
      params['user'] = 'bar@chromium.org'
      with self.assertLogs(level='WARNING') as logs:
        response = self.Post('/pinpoint/new/bisect', params)
      self.assertEqual(response.status_int, 200)
      self.assertEqual('application/json', response.content_type)
      self.assertEqual('nosniff',
                       response.headers.get('X-Content-Type-Options'))
      self._AssertUserDelegationLog(logs, sa, 'bar@chromium.org', False)
      self.assertEqual('bar@chromium.org',
                       mock_pinpoint.call_args[0][0]['user'])

  @mock.patch.object(pinpoint_request, '_ENFORCE_USER_DELEGATION', True)
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(utils, 'IsGroupMember',
                     mock.MagicMock(side_effect=utils.GroupMemberAuthFailed))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPost_DelegationMembershipCheckFails_Enforced_Returns403(
      self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'job-1'}
    sa = 'perf-sa@skia-infra-corp.iam.gserviceaccount.com'
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(users.User(sa))
    params = self._AddBisectTestMetadata()
    params['user'] = 'bar@chromium.org'
    with self.assertLogs(level='WARNING') as logs:
      response = self.Post('/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertIn('error', json.loads(response.body))
    self._AssertUserDelegationLog(logs, sa, 'bar@chromium.org', True)
    self.assertFalse(mock_pinpoint.called)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(pinpoint_request, 'PinpointParamsFromBisectParams',
                     mock.MagicMock(return_value={'test': 'result'}))
  def testPost_NewJob_Fails(self, mock_pinpoint):
    mock_pinpoint.return_value = {'error': 'something'}
    self.SetCurrentUser('foo@chromium.org')
    params = {'a': 'b', 'c': 'd'}
    response = self.testapp.post('/pinpoint/new/bisect', params, expect_errors=True)

    expected_args = mock.call({'test': 'result'})
    self.assertEqual([expected_args], mock_pinpoint.call_args_list)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual({'error': 'something'}, json.loads(response.body))
    self.assertEqual(response.status_int, 400)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(pinpoint_request, 'PinpointParamsFromBisectParams',
                     mock.MagicMock(return_value={'test': 'result'}))
  def testPost_Succeeds(self, mock_pinpoint):
    mock_pinpoint.return_value = {'foo': 'bar'}
    self.SetCurrentUser('foo@chromium.org')
    params = {'a': 'b', 'c': 'd'}
    response = self.testapp.post('/pinpoint/new/bisect', params)

    expected_args = mock.call({'test': 'result'})
    self.assertEqual([expected_args], mock_pinpoint.call_args_list)
    self.assertEqual('application/json', response.content_type)
    self.assertEqual('nosniff', response.headers.get('X-Content-Type-Options'))
    self.assertEqual({'foo': 'bar'}, json.loads(response.body))

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=False))
  def testPinpointParams_InvalidSheriff_RaisesError(self):
    params = {'test_path': 'ChromiumPerf/foo/blah/foo'}
    with self.assertRaises(pinpoint_request.InvalidParamsError):
      pinpoint_request.PinpointParamsFromBisectParams(params)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(pinpoint_request, 'PinpointParamsFromBisectParams',
                     mock.MagicMock(return_value={'test': 'result'}))
  def testPost_Succeeds_AddsToAlert(self, mock_pinpoint):
    mock_pinpoint.return_value = {'jobId': 'bar'}
    self.SetCurrentUser('foo@chromium.org')

    test_key = utils.TestKey('M/B/S/foo')
    anomaly_entity = anomaly.Anomaly(
        start_revision=1, end_revision=2, test=test_key)
    anomaly_entity.put()

    params = {
        'a':
            'b',
        'c':
            'd',
        'alerts':
            json.dumps(
                utils.ConvertBytesBeforeJsonDumps(
                    [anomaly_entity.key.urlsafe()]))
    }
    response = self.testapp.post('/pinpoint/new/bisect', params)

    expected_args = mock.call({'test': 'result'})
    self.assertEqual([expected_args], mock_pinpoint.call_args_list)
    self.assertEqual({'jobId': 'bar'}, json.loads(response.body))
    self.assertEqual(['bar'], anomaly_entity.pinpoint_bisects)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_service, 'NewJob')
  @mock.patch.object(pinpoint_request, 'PinpointParamsFromBisectParams',
                     mock.MagicMock(return_value={'test': 'result'}))
  def testPost_Fails_AddsToAlert(self, mock_pinpoint):
    mock_pinpoint.return_value = {'error': 'bar'}
    self.SetCurrentUser('foo@chromium.org')

    test_key = utils.TestKey('M/B/S/foo')
    anomaly_entity = anomaly.Anomaly(
        start_revision=1, end_revision=2, test=test_key)
    anomaly_entity.put()

    params = {
        'a':
            'b',
        'c':
            'd',
        'alerts':
            json.dumps(
                utils.ConvertBytesBeforeJsonDumps(
                    [anomaly_entity.key.urlsafe()]))
    }
    response = self.testapp.post('/pinpoint/new/bisect', params, expect_errors=True)

    expected_args = mock.call({'test': 'result'})
    self.assertEqual([expected_args], mock_pinpoint.call_args_list)
    self.assertEqual({'error': 'bar'}, json.loads(response.body))
    self.assertEqual(response.status_int, 400)
    self.assertEqual([], anomaly_entity.pinpoint_bisects)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_ComparisonMagnitude_Added(self):
    test_key = utils.TestKey('ChromiumPerf/mac/cc_perftests/foo')
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'cc_perftests': {
                                'foo': {}
                            }})
    anomaly_entity = anomaly.Anomaly(
        start_revision=1,
        end_revision=2,
        test=test_key,
        median_before_anomaly=1,
        median_after_anomaly=10)
    anomaly_entity.put()

    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/mac/cc_perftests/foo',
        'story_filter':
            'required',
        'alerts':
            json.dumps(
                utils.ConvertBytesBeforeJsonDumps(
                    [anomaly_entity.key.urlsafe()]))
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual(9, results['comparison_magnitude'])
    self.assertEqual(
        six.ensure_str(anomaly_entity.key.urlsafe()),
        json.loads(results['tags'])['alert'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_NonTelemetry(self):
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'cc_perftests': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/cc_perftests/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('mac', results['configuration'])
    self.assertEqual('cc_perftests', results['benchmark'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual('performance', results['comparison_mode'])
    self.assertEqual(1, results['bug_id'])
    self.assertEqual(params['test_path'],
                     json.loads(results['tags'])['test_path'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_Telemetry(self):
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'foo',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('mac', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('performance_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual('performance', results['comparison_mode'])
    self.assertEqual(1, results['bug_id'])
    self.assertEqual('foo', results['story'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_WebviewTelemetry(self):
    testing_common.AddTests(['ChromiumPerf'], ['Android Nexus5X WebView Perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'story_filter':
            'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('Android Nexus5X WebView Perf', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('performance_webview_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual('performance', results['comparison_mode'])
    self.assertEqual(1, results['bug_id'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_LacrosEve(self):
    testing_common.AddTests(['ChromiumPerf'], ['lacros-eve-perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/lacros-eve-perf/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('lacros-eve-perf', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('performance_test_suite_eve', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual('performance', results['comparison_mode'])
    self.assertEqual(1, results['bug_id'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_IsolateTarget_FuchsiaPerf_WebEngine(self):
    testing_common.AddTests(['ChromiumPerf'], ['fuchsia-perf-fyi'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/fuchsia-perf-fyi/system_health/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('fuchsia-perf-fyi', results['configuration'])
    self.assertEqual('system_health', results['benchmark'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('performance_web_engine_test_suite', results['target'])
    self.assertEqual('foo@chromium.org', results['user'])
    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertEqual('performance', results['comparison_mode'])
    self.assertEqual(1, results['bug_id'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_Metric_TopLevelOnly(self):
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'blink_perf': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/blink_perf/foo',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('foo', results['chart'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_Metric_ChartAndTrace(self):
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'blink_perf': {
                                'foo': {
                                    'http___bar.html': {}
                                }
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/blink_perf/foo/http___bar.html',
        'story_filter': 'required',
    })
    t = graph_data.TestMetadata(
        id=params['test_path'], unescaped_story_name='http://bar.html')
    t.UpdateSheriff()
    t.put()
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('foo', results['chart'])
    self.assertEqual('http://bar.html', results['trace'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_Metric_GroupingLabelChartAndTrace(self):
    testing_common.AddTests(
        ['ChromiumPerf'], ['mac'],
        {'blink_perf': {
            'foo': {
                'label': {
                    'bar.html': {}
                }
            }
        }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/blink_perf/foo/label/bar.html',
        'story_filter': 'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'],)
    t.UpdateSheriff()
    t.put()
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('label', results['grouping_label'])
    self.assertEqual('foo', results['chart'])
    self.assertEqual('bar.html', results['trace'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_BisectMode_Invalid_RaisesError(self):
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/blink_perf/foo/label/bar.html',
        'bisect_mode': 'foo',
        'story_filter': 'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'],)
    t.UpdateSheriff()
    t.put()
    with self.assertRaises(pinpoint_request.InvalidParamsError):
      pinpoint_request.PinpointParamsFromBisectParams(params)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_BisectMode_Functional(self):
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/mac/blink_perf/foo/label/bar.html',
        'bisect_mode': 'functional',
        'story_filter': 'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'],)
    t.UpdateSheriff()
    t.put()
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('functional', results['comparison_mode'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  def testPinpointParams_ConvertsCommitsToGitHashes(self):
    testing_common.AddTests(['ChromiumPerf'], ['android-webview-nexus5x'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'start_commit': '1234',
        'end_commit': '5678',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('abcd', results['start_git_hash'])
    self.assertEqual('abcd', results['end_git_hash'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering')
  def testPinpointParams_SkipsConvertingHashes(self, mock_crrev):
    testing_common.AddTests(['ChromiumPerf'], ['android-webview-nexus5x'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'bug_id': '',
        'story_filter': 'required',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('abcd1234', results['start_git_hash'])
    self.assertEqual('efgh5678', results['end_git_hash'])
    self.assertFalse(mock_crrev.called)

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_SplitsStatistics(self):
    statistic_types = ['avg', 'min', 'max', 'sum', 'std', 'count']

    for s in statistic_types:
      testing_common.AddTests(['ChromiumPerf'], ['mac'],
                              {'system_health': {
                                  'foo_%s' % s: {}
                              }})
      params = GenerateBisectRequestParams({
          'test_path': 'ChromiumPerf/mac/system_health/foo_%s' % s,
          'story_filter': 'required',
          'bug_id': -1,
      })
      results = pinpoint_request.PinpointParamsFromBisectParams(params)

      self.assertEqual(s, results['statistic'])
      self.assertEqual('foo', results['chart'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_WithPin(self):
    testing_common.AddTests(['ChromiumPerf'], ['android-webview-nexus5x'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'ChromiumPerf/android-webview-nexus5x/system_health/foo',
        'story_filter': 'required',
        'pin': 'https://path/to/patch',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual('https://path/to/patch', results['pin'])

  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering')
  def testPinpointParams_V8(self, mock_crrev):
    mock_crrev.return_value = {'git_sha': 'acbd'}
    testing_common.AddTests(['internal.client.v8'], ['Pixel2'],
                            {'v8': {
                                'JSTests': {
                                    'Array': {
                                        'Total': {}
                                    }
                                }
                            }})
    params = GenerateBisectRequestParams({
        'test_path': 'internal.client.v8/Pixel2/v8/JSTests/Array/Total',
        'start_commit': '1234',
        'end_commit': '5678',
        'story_filter': 'required',
        'pin': 'https://path/to/patch',
    })
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertNotIn('grouping_label', results)
    self.assertNotIn('trace', results)
    self.assertEqual('', results['chart'])
    self.assertEqual('', results['target'])
    mock_crrev.assert_any_call(
        number='1234',
        numbering_identifier='refs/heads/main',
        numbering_type='COMMIT_POSITION',
        project='chromium',
        repo='v8/v8')


class PinpointNewBisectComparisonMagnitude(testing_common.TestCase):

  def setUp(self):
    super().setUp()
    self.SetCurrentUser('foo@chromium.org')

    namespaced_stored_object.Set('repositories', {
        'chromium': {
            'some': 'params'
        },
        'v8': {
            'more': 'params'
        }
    })

  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_NoAlert(self):
    testing_common.AddTests(['ChromiumPerf'], ['Android Nexus5X WebView Perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'start_commit':
            '1051',
        'end_commit':
            '1151',
        'story_filter':
            'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'])
    t.put()

    rows = dict(
        itertools.chain(
            list(
                zip(
                    itertools.islice(itertools.count(1000, 2), 50),
                    itertools.repeat({'value': 0.1}))),
            list(
                zip(
                    itertools.islice(itertools.count(1101, 2), 50),
                    itertools.repeat({'value': 0.5})))))

    testing_common.AddRows(params['test_path'], rows)
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual(0.4, results['comparison_magnitude'])

  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  @mock.patch.object(pinpoint_request.crrev_service, 'GetCommit')
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_GitHashes(self, mock_commit):

    def _MockCommit(git_sha):
      if git_sha == 'abc':
        return {'number': 1050}
      return {'number': 1150}

    mock_commit.side_effect = _MockCommit
    testing_common.AddTests(['ChromiumPerf'], ['Android Nexus5X WebView Perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'start_commit':
            'abc',
        'end_commit':
            'def',
        'story_filter':
            'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'])
    t.put()

    rows = dict(
        itertools.chain(
            list(
                zip(
                    itertools.islice(itertools.count(1000, 2), 50),
                    itertools.repeat({'value': 0.1}))),
            list(
                zip(
                    itertools.islice(itertools.count(1101, 2), 50),
                    itertools.repeat({'value': 0.5})))))

    testing_common.AddRows(params['test_path'], rows)
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertEqual(0.4, results['comparison_magnitude'])

  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_NoData(self):
    testing_common.AddTests(['ChromiumPerf'], ['Android Nexus5X WebView Perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'start_commit':
            '1050',
        'end_commit':
            '1150',
        'story_filter':
            'required',
    })
    t = graph_data.TestMetadata(id=params['test_path'])
    t.put()

    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    self.assertFalse('comparison_magnitude' in results)

  @mock.patch.object(pinpoint_request.crrev_service, 'GetNumbering',
                     mock.MagicMock(return_value={'git_sha': 'abcd'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointParams_OverriddenAnomalyConfig(self):
    testing_common.AddTests(['ChromiumPerf'], ['Android Nexus5X WebView Perf'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = GenerateBisectRequestParams({
        'test_path':
            'ChromiumPerf/Android Nexus5X WebView Perf/system_health/foo',
        'start_commit':
            '1051',
        'end_commit':
            '1151',
        'story_filter':
            'required',
    })
    a = anomaly_config.AnomalyConfig()
    a.config = {'min_segment_size': 1}
    a.patterns = ['*/*/*/*']
    a.put()

    t = graph_data.TestMetadata(id=params['test_path'])
    t.overridden_anomaly_config = a.key
    t.put()

    rows = dict(
        itertools.chain(
            list(
                zip(
                    itertools.islice(itertools.count(1000, 2), 75),
                    itertools.repeat({'value': -100.0}))), [(1050, {
                        'value': 0.1
                    })],
            list(
                zip(
                    itertools.islice(itertools.count(1101, 2), 50),
                    itertools.repeat({'value': 0.5})))))

    testing_common.AddRows(params['test_path'], rows)
    results = pinpoint_request.PinpointParamsFromBisectParams(params)

    # We overrode the anomaly config with a window of 1, and there's only a
    # single row with value 0.1, the rest are 0.0.
    self.assertEqual(0.4, results['comparison_magnitude'])
