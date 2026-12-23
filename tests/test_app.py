import fcntl
import importlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


class PkgSyncAppTestCase(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.config_dir = self.root / 'etc' / 'pkgsync'
        self.default_conf = self.root / 'etc' / 'default' / 'pkgsync'
        self.log_dir = self.root / 'log' / 'pkgsync'
        self.log_main = self.root / 'log' / 'pkgsync.log'
        self.config_dir.mkdir(parents=True)
        self.default_conf.parent.mkdir(parents=True)
        self.log_dir.mkdir(parents=True)
        self.default_conf.write_text('ENABLE="yes"\n', encoding='utf-8')
        self.environment = {
            'PKGSYNC_CONFIG_DIR': str(self.config_dir),
            'PKGSYNC_DEFAULT_CONF': str(self.default_conf),
            'PKGSYNC_LOG_DIR': str(self.log_dir),
            'PKGSYNC_LOG_MAIN': str(self.log_main),
            'PKGSYNC_SECRET_KEY': 'test-only-secret-key-with-at-least-32-characters',
            'PKGSYNC_COMMAND': 'pkgsync-test',
            'PKGSYNC_RUN_LOCK_FILE': str(self.root / 'pkgsync-manager.run')
        }
        self.old_environment = {key: os.environ.get(key) for key in self.environment}
        os.environ.update(self.environment)
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import app
        self.module = importlib.reload(app)
        self.module.save_users({'admin': self.module.generate_password_hash('old-password')})
        self.client = self.module.app.test_client()

    def tearDown(self):
        for key, value in self.old_environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tempdir.cleanup()

    def login(self):
        with self.client.session_transaction() as session:
            session['logged_in'] = True
            session['user'] = 'admin'

    def post_json(self, endpoint, payload):
        return self.client.post(endpoint, json=payload)

    def test_no_default_credentials_are_created(self):
        users_file = self.config_dir / 'users.json'
        users_file.unlink()
        response = self.client.post('/login', data={'username': 'admin', 'password': 'pkgsync'})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(users_file.exists())
        self.module.save_users({'admin': self.module.generate_password_hash('correct-password')})
        response = self.client.post('/login', data={'username': 'admin', 'password': 'correct-password'})
        self.assertEqual(response.status_code, 302)

    def test_login_preserves_password_whitespace(self):
        password = '  spaced-password  '
        self.module.save_users({'admin': self.module.generate_password_hash(password)})
        response = self.client.post('/login', data={'username': 'admin', 'password': password})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            self.assertTrue(session['logged_in'])

    def test_source_files_are_not_public_and_index_requires_login(self):
        self.assertEqual(self.client.get('/app.py').status_code, 404)
        self.assertEqual(self.client.get('/').status_code, 302)
        self.login()
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        response.close()

    def test_file_read_rejects_traversal_prefix_and_protected_files(self):
        self.login()
        outside = self.root / 'outside.txt'
        outside.write_text('outside', encoding='utf-8')
        sibling = self.root / 'etc' / 'pkgsync-evil'
        sibling.mkdir()
        sibling_file = sibling / 'secret.txt'
        sibling_file.write_text('sibling', encoding='utf-8')
        for path in (outside, self.config_dir / '..' / '..' / 'outside.txt', sibling_file, self.config_dir / 'users.json'):
            response = self.post_json('/api/files/read', {'path': str(path)})
            self.assertEqual(response.status_code, 403, str(path))
        self.assertEqual(self.post_json('/api/files/read', {'path': '\x00'}).status_code, 403)
        valid = self.config_dir / 'musthave'
        valid.write_text('vim\n', encoding='utf-8')
        response = self.post_json('/api/files/read', {'path': str(valid)})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['content'], 'vim\n')

    def test_file_save_is_atomic_and_cannot_escape_config(self):
        self.login()
        outside = self.root / 'outside.txt'
        outside.write_text('original', encoding='utf-8')
        for path in (self.config_dir / '..' / '..' / 'outside.txt', self.config_dir / 'users.json', self.root / 'etc' / 'pkgsync-evil' / 'new'):
            response = self.post_json('/api/files/save', {'path': str(path), 'content': 'changed'})
            self.assertEqual(response.status_code, 403, str(path))
        self.assertEqual(outside.read_text(encoding='utf-8'), 'original')
        fragment = self.config_dir / 'musthave.d' / '10-extra'
        response = self.post_json('/api/files/save', {'path': str(fragment), 'content': 'curl\n'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(fragment.read_text(encoding='utf-8'), 'curl\n')
        self.assertEqual(list(self.config_dir.rglob('.pkgsync-*')), [])

    def test_delete_only_allows_numeric_or_fragment_files(self):
        self.login()
        regular = self.config_dir / 'musthave'
        regular.write_text('vim\n', encoding='utf-8')
        numeric = self.config_dir / 'musthave.1'
        numeric.write_text('curl\n', encoding='utf-8')
        fragment = self.config_dir / 'musthave.d' / '01-base'
        fragment.parent.mkdir()
        fragment.write_text('git\n', encoding='utf-8')
        outside = self.root / 'outside.1'
        outside.write_text('outside\n', encoding='utf-8')
        self.assertEqual(self.post_json('/api/files/delete', {'path': str(regular)}).status_code, 403)
        self.assertEqual(self.post_json('/api/files/delete', {'path': str(outside)}).status_code, 403)
        self.assertEqual(self.post_json('/api/files/delete', {'path': str(self.config_dir / 'users.json')}).status_code, 403)
        self.assertEqual(self.post_json('/api/files/delete', {'path': str(numeric)}).status_code, 200)
        self.assertEqual(self.post_json('/api/files/delete', {'path': str(fragment)}).status_code, 200)
        self.assertFalse(numeric.exists())
        self.assertFalse(fragment.exists())
        self.assertTrue(outside.exists())

    def test_log_read_rejects_traversal_prefix_and_symlinks(self):
        self.login()
        outside = self.root / 'outside.log'
        outside.write_text('secret log', encoding='utf-8')
        sibling = self.root / 'log' / 'pkgsync-evil'
        sibling.mkdir()
        sibling_file = sibling / 'secret.log'
        sibling_file.write_text('sibling', encoding='utf-8')
        link = self.log_dir / 'link.log'
        link.symlink_to(outside)
        for path in (outside, self.log_dir / '..' / '..' / 'outside.log', sibling_file, link):
            response = self.client.get('/api/log', query_string={'path': str(path)})
            self.assertEqual(response.status_code, 403, str(path))
        valid = self.log_dir / 'removefromlists.log'
        valid.write_text('ok\n', encoding='utf-8')
        response = self.client.get('/api/log', query_string={'path': str(valid)})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['content'], 'ok\n')

    def test_backup_excludes_credentials_special_files_and_symlinks(self):
        self.login()
        (self.config_dir / 'musthave').write_text('vim\n', encoding='utf-8')
        (self.config_dir / 'ignored.all').write_text('ignored\n', encoding='utf-8')
        (self.config_dir / '.secret_key').write_text('not-a-real-secret', encoding='utf-8')
        outside = self.root / 'outside.txt'
        outside.write_text('outside\n', encoding='utf-8')
        (self.config_dir / 'linked').symlink_to(outside)
        response = self.client.get('/api/backup-download')
        self.assertEqual(response.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(response.data)) as backup:
            self.assertEqual(backup.namelist(), ['pkgsync/musthave'])
            self.assertEqual(backup.read('pkgsync/musthave'), b'vim\n')

    def test_service_toggle_requires_a_boolean(self):
        self.login()
        response = self.post_json('/api/service-toggle', {'enabled': 'false'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('ENABLE="yes"', self.default_conf.read_text(encoding='utf-8'))
        response = self.post_json('/api/service-toggle', {'enabled': False})
        self.assertEqual(response.status_code, 200)
        self.assertIn('ENABLE="no"', self.default_conf.read_text(encoding='utf-8'))

    def test_password_change_validates_and_persists(self):
        self.login()
        self.assertEqual(self.post_json('/api/change-password', {
            'current_password': 'old-password', 'new_password': 'short'
        }).status_code, 400)
        self.assertEqual(self.post_json('/api/change-password', {
            'current_password': 'wrong', 'new_password': 'new-password'
        }).status_code, 400)
        response = self.post_json('/api/change-password', {
            'current_password': 'old-password', 'new_password': 'new-password'
        })
        self.assertEqual(response.status_code, 200)
        users = self.module.load_users()
        self.assertTrue(self.module.check_password_hash(users['admin'], 'new-password'))

    def test_malformed_users_file_is_not_replaced(self):
        users_file = self.config_dir / 'users.json'
        users_file.write_text('{not json', encoding='utf-8')
        self.client.post('/login', data={'username': 'admin', 'password': 'anything'})
        self.assertEqual(users_file.read_text(encoding='utf-8'), '{not json')

    def test_run_validates_flags_and_rejects_concurrent_execution(self):
        self.login()
        self.assertEqual(self.post_json('/api/run', {'flag': ['-t']}).status_code, 400)
        self.assertEqual(self.post_json('/api/run', {'flag': '-t;id'}).status_code, 400)
        completed = subprocess.CompletedProcess(['pkgsync-test', '-t'], 0, stdout='ok\n')
        with mock.patch.object(self.module.subprocess, 'run', return_value=completed) as run:
            response = self.post_json('/api/run', {'flag': '-t'})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(run.call_args.args[0], ['pkgsync-test', '-t'])
        self.module.RUN_LOCK.acquire()
        try:
            self.assertEqual(self.post_json('/api/run', {'flag': '-t'}).status_code, 409)
        finally:
            self.module.RUN_LOCK.release()

    def test_run_lock_is_shared_between_processes(self):
        self.login()
        with open(self.module.RUN_LOCK_FILE, 'a+', encoding='utf-8') as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                response = self.post_json('/api/run', {'flag': '-t'})
                self.assertEqual(response.status_code, 409)
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        completed = subprocess.CompletedProcess(['pkgsync-test', '-t'], 0, stdout='ok\n')
        with mock.patch.object(self.module.subprocess, 'run', return_value=completed):
            self.assertEqual(self.post_json('/api/run', {'flag': '-t'}).status_code, 200)

    def test_json_endpoints_reject_malformed_payloads(self):
        self.login()
        for endpoint in ('/api/files/read', '/api/files/save', '/api/files/delete', '/api/run', '/api/change-password'):
            response = self.client.post(endpoint, data='not-json', content_type='application/json')
            self.assertEqual(response.status_code, 400, endpoint)


if __name__ == '__main__':
    unittest.main()
