# Copyright 2026 The Chromium Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

from __future__ import print_function
from __future__ import division
from __future__ import absolute_import

import os
import unittest
from unittest import mock

import flask
import webtest

from dashboard.pinpoint import dispatcher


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

  def testStripsHttpProxyHeader(self):
    ambient_http_proxy = os.environ.get('HTTP_PROXY')
    seen = {}

    def _FakeCommit():
      seen['os_env_http_proxy'] = os.environ.get('HTTP_PROXY')
      seen['os_env_custom'] = os.environ.get('HTTP_X_CUSTOM_HEADER')
      seen['wsgi_http_proxy'] = flask.request.environ.get('HTTP_PROXY')
      seen['header_custom'] = flask.request.headers.get('X-Custom-Header')
      return 'ok', 200

    app = webtest.TestApp(dispatcher.APP)
    with mock.patch.object(
        dispatcher.handlers.commit,
        'CommitHandlerPost',
        side_effect=_FakeCommit):
      response = app.post(
          '/api/commit',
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


if __name__ == '__main__':
  unittest.main()
