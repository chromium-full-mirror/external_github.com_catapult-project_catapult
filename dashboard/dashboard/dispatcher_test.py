# Copyright 2018 The Chromium Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

from __future__ import print_function
from __future__ import division
from __future__ import absolute_import

import json
import os
import unittest
from unittest import mock

import flask
from google.appengine.api import users
import webtest

from dashboard import pinpoint_request
from dashboard.common import testing_common
from dashboard.common import utils
from dashboard.services import pinpoint_service


class DispatcherTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    # wrap_wsgi_app replaces os.environ with RequestLocalEnviron and copies WSGI
    # entries into it without restoring them after a request returns.
    orig_env = dict(os.environ)

    def _RestoreEnviron():
      os.environ.clear()
      os.environ.update(orig_env)

    self.addCleanup(_RestoreEnviron)

  def _ImportDispatcher(self):
    # load_from_prod requires this:
    os.environ['APPLICATION_ID'] = 'testbed-test'
    with mock.patch('google.cloud.logging.Client'):
      # pylint: disable=import-outside-toplevel
      from dashboard import dispatcher
    return dispatcher

  def testImport(self):
    self._ImportDispatcher()

  def testStripsHttpProxyHeader(self):
    dispatcher = self._ImportDispatcher()
    ambient_http_proxy = os.environ.get('HTTP_PROXY')
    seen = {}

    def _FakeNavbar():
      seen['os_env_http_proxy'] = os.environ.get('HTTP_PROXY')
      seen['os_env_custom'] = os.environ.get('HTTP_X_CUSTOM_HEADER')
      seen['wsgi_http_proxy'] = flask.request.environ.get('HTTP_PROXY')
      seen['header_custom'] = flask.request.headers.get('X-Custom-Header')
      return 'ok', 200

    app = webtest.TestApp(dispatcher.APP)
    with mock.patch.object(
        dispatcher.navbar, 'NavbarHandlerPost', side_effect=_FakeNavbar):
      response = app.post(
          '/navbar',
          headers={
              'Proxy': 'http://proxy.invalid:8080',
              'X-Custom-Header': 'preserved',
          })

    self.assertEqual(response.status_int, 200)
    self.assertIsNone(seen['wsgi_http_proxy'])
    self.assertNotEqual(seen['os_env_http_proxy'], 'http://proxy.invalid:8080')
    self.assertEqual(seen['os_env_http_proxy'], ambient_http_proxy)
    self.assertEqual(seen['os_env_custom'], 'preserved')
    self.assertEqual(seen['header_custom'], 'preserved')


@mock.patch.object(pinpoint_request, 'FindMagnitudeBetweenCommits',
                   mock.MagicMock(return_value=None))
class DispatcherPinpointAuthTest(testing_common.TestCase):

  def setUp(self):
    super().setUp()
    # pylint: disable=import-outside-toplevel
    from dashboard import dispatcher
    self.testapp = webtest.TestApp(dispatcher.flask_app)

  def testPinpointPerfTry_Unauthenticated_RedirectsToLogin(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(None)
    with mock.patch.object(users, 'create_login_url',
                           mock.MagicMock(return_value='/login')):
      response = self.Post('/pinpoint/new/perf_try', expect_errors=True)
    self.assertEqual(response.status_int, 302)

  def testPinpointPerfTry_NonInternalUser_Returns403(self):
    self.SetCurrentUserOAuth(None)
    response = self.Post(
        '/pinpoint/new/perf_try',
        extra_environ={'USER_EMAIL': 'external@example.com'},
        expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertIn('deprecated', response.text)

  def testPinpointPerfTry_InternalAoDNotGranted_Returns403(self):
    self.SetCurrentUserOAuth(None)
    email = 'internal@example.com'
    testing_common.SetIsInternalUser(email, True)
    self.SetUserGroupMembership(email, 'chromeperf-access-eligible', True)
    self.SetUserGroupMembership(email, 'chromeperf-access-granted', False)
    response = self.Post(
        '/pinpoint/new/perf_try',
        extra_environ={'USER_EMAIL': email},
        expect_errors=True)
    self.assertEqual(response.status_int, 403)
    self.assertIn('legacy-chromeperf-aod', response.text)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointPerfTry_InternalAoDUser_Succeeds(self):
    self.SetCurrentUserOAuth(None)
    email = 'internal@example.com'
    testing_common.SetIsInternalUser(email, True)
    self.SetUserGroupMembership(email, 'chromeperf-access-eligible', True)
    self.SetUserGroupMembership(email, 'chromeperf-access-granted', True)
    params = {
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'required',
        'start_commit': 'abcd1234',
        'end_commit': 'efgh5678',
        'extra_test_args': '',
    }
    response = self.Post(
        '/pinpoint/new/perf_try', params, extra_environ={'USER_EMAIL': email})
    self.assertEqual(response.status_int, 200)
    self.assertEqual({'jobId': 'job-1'}, json.loads(response.body))
    self.assertEqual(email, pinpoint_service.NewJob.call_args[0][0]['user'])

  def testPinpointPrefill_Unauthenticated_RedirectsToLogin(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(None)
    with mock.patch.object(users, 'create_login_url',
                           mock.MagicMock(return_value='/login')):
      response = self.Post(
          '/pinpoint/new/prefill', {'test_path': 'M/B/S/foo'},
          expect_errors=True)
    self.assertEqual(response.status_int, 302)

  def testPinpointPrefill_InternalAoDUser_Succeeds(self):
    self.SetCurrentUserOAuth(None)
    email = 'internal@example.com'
    testing_common.SetIsInternalUser(email, True)
    self.SetUserGroupMembership(email, 'chromeperf-access-eligible', True)
    self.SetUserGroupMembership(email, 'chromeperf-access-granted', True)
    testing_common.AddTests(['M'], ['B'], {'S': {'foo': {}}})
    test = utils.TestKey('M/B/S/foo').get()
    test.unescaped_story_name = 'foo:bar'
    test.put()
    response = self.Post(
        '/pinpoint/new/prefill', {'test_path': 'M/B/S/foo'},
        extra_environ={'USER_EMAIL': email})
    self.assertEqual(response.status_int, 200)
    self.assertEqual({'story_filter': 'foo:bar'}, json.loads(response.body))

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(
      utils, 'IsValidSheriffUser',
      mock.MagicMock(
          side_effect=lambda email='': email == 'sheriff@google.com'))
  def testPinpointBisect_Unauthenticated_Returns401(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(None)
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = {
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'foo',
        'start_commit': 'abcd1234',
        'end_commit': 'efgh5678',
        'bisect_mode': 'performance',
        'bug_id': '1',
        'user': 'sheriff@google.com',
    }
    response = self.Post('/pinpoint/new/bisect', params, expect_errors=True)
    self.assertEqual(response.status_int, 401)
    self.assertEqual({'error': 'User not authenticated.'},
                     json.loads(response.body))
    self.assertFalse(pinpoint_service.NewJob.called)

  @mock.patch.object(pinpoint_service, 'NewJob',
                     mock.MagicMock(return_value={'jobId': 'job-1'}))
  @mock.patch.object(utils, 'IsAllowedToDelegate',
                     mock.MagicMock(return_value=True))
  @mock.patch.object(utils, 'IsValidSheriffUser',
                     mock.MagicMock(return_value=True))
  def testPinpointBisect_OAuthServiceAccount_AllowedWithoutAoD(self):
    self.UnsetCurrentUser()
    self.SetCurrentUserOAuth(
        users.User('perf-sa@skia-infra-corp.iam.gserviceaccount.com'))
    testing_common.AddTests(['ChromiumPerf'], ['mac'],
                            {'system_health': {
                                'foo': {}
                            }})
    params = {
        'test_path': 'ChromiumPerf/mac/system_health/foo',
        'story_filter': 'foo',
        'start_commit': 'abcd1234',
        'end_commit': 'efgh5678',
        'bisect_mode': 'performance',
        'bug_id': '1',
        'user': 'alice@google.com',
    }
    response = self.Post('/pinpoint/new/bisect', params)
    self.assertEqual(response.status_int, 200)
    self.assertEqual({'jobId': 'job-1'}, json.loads(response.body))
    self.assertEqual('alice@google.com',
                     pinpoint_service.NewJob.call_args[0][0]['user'])


if __name__ == '__main__':
  unittest.main()
