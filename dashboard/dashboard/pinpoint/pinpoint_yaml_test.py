# Copyright 2026 The Chromium Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Tests for Pinpoint App Engine handler configuration and routing."""

from __future__ import absolute_import

import os
import re
import unittest
from urllib import parse as urlparse
import yaml

from dashboard.pinpoint import dispatcher

_DASHBOARD_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), '..', '..'))


def _LoadYaml(filename):
  path = os.path.join(_DASHBOARD_DIR, filename)
  with open(path, encoding='utf-8') as f:
    return yaml.safe_load(f)


def _MatchHandler(handlers, url_path):
  """Returns the first App Engine handler matching url_path."""
  for handler in handlers:
    pattern = handler['url']
    if 'static_dir' in handler:
      prefix = pattern.rstrip('/') + '/'
      if url_path == pattern or url_path.startswith(prefix):
        return handler
    elif re.fullmatch(pattern, url_path):
      return handler
  return None


class PinpointYamlConfigTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.pinpoint_config = _LoadYaml('pinpoint.yaml')
    self.handlers = self.pinpoint_config['handlers']

  def _AssertAdminHttpsScriptHandler(self, url_path):
    handler = _MatchHandler(self.handlers, url_path)
    self.assertIsNotNone(handler,
                         'No handler matched %r in pinpoint.yaml' % (url_path,))
    self.assertEqual(
        handler.get('script'), 'auto',
        'Handler for %r must dispatch to script: auto' % (url_path,))
    self.assertEqual(
        handler.get('login'), 'admin',
        'Handler for %r must set login: admin' % (url_path,))
    self.assertEqual(
        handler.get('secure'), 'always',
        'Handler for %r must set secure: always' % (url_path,))

  def testCronRoutesRequireAdminAndHttps(self):
    cron_routes = sorted(rule.rule
                         for rule in dispatcher.APP.url_map.iter_rules()
                         if rule.rule.startswith('/cron/'))
    self.assertTrue(cron_routes, 'Expected at least one /cron/ route')
    for route in cron_routes:
      with self.subTest(route=route):
        self._AssertAdminHttpsScriptHandler(route)

  def testPinpointCronYamlEntriesRequireAdminAndHttps(self):
    for filename in ('cron.yaml', 'cron-stage.yaml'):
      cron_config = _LoadYaml(filename)
      pinpoint_entries = [
          entry for entry in cron_config.get('cron', [])
          if entry.get('target') == 'pinpoint'
      ]
      self.assertTrue(
          pinpoint_entries,
          'Expected at least one pinpoint cron entry in %s' % (filename,))
      for entry in pinpoint_entries:
        url_path = urlparse.urlsplit(entry['url']).path
        with self.subTest(filename=filename, url=url_path):
          self._AssertAdminHttpsScriptHandler(url_path)

  def testInternalHandlersRequireAdminAndHttps(self):
    for url_path in (
        '/api/generate-results2/1234',
        '/api/run/1234',
        '/_ah/push-handlers/task-updates',
    ):
      with self.subTest(url=url_path):
        self._AssertAdminHttpsScriptHandler(url_path)


if __name__ == '__main__':
  unittest.main()
