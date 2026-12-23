import unittest
from unittest import mock

try:
    import pkgsync_appindicator as indicator
except (ImportError, ValueError):
    indicator = None


@unittest.skipIf(indicator is None, 'Dependencias GI no disponibles')
class PkgSyncIndicatorTestCase(unittest.TestCase):
    def setUp(self):
        self.indicator = indicator.PkgSyncIndicator.__new__(indicator.PkgSyncIndicator)

    def test_process_matching_uses_exact_paths(self):
        manager = mock.Mock()
        manager.info = {
            'exe': '/usr/bin/python3',
            'cmdline': ['/usr/sbin/pkgsync-manager'],
            'name': 'pkgsync-manager'
        }
        pkgsync = mock.Mock()
        pkgsync.info = {
            'exe': '/usr/bin/python3',
            'cmdline': ['python3', '/usr/sbin/pkgsync', '-t'],
            'name': 'python3'
        }
        with mock.patch.object(indicator.psutil, 'process_iter', return_value=[manager]):
            self.assertIsNone(self.indicator.find_pkgsync_process())
        with mock.patch.object(indicator.psutil, 'process_iter', return_value=[manager, pkgsync]):
            self.assertIs(self.indicator.find_pkgsync_process(), pkgsync)

    def test_notification_close_callback_returns_false(self):
        notification = mock.Mock()
        self.assertFalse(self.indicator.close_notification(notification))
        notification.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
