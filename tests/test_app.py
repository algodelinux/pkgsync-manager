import atexit
import concurrent.futures
import io
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

_TEST_ROOT = tempfile.TemporaryDirectory()
atexit.register(_TEST_ROOT.cleanup)
os.environ['PKGSYNC_CONFIG_DIR'] = os.path.join(_TEST_ROOT.name, 'initial-config')
os.environ['PKGSYNC_DEFAULT_CONF'] = os.path.join(_TEST_ROOT.name, 'initial-default')
os.environ['PKGSYNC_LOG_DIR'] = os.path.join(_TEST_ROOT.name, 'initial-logs')
os.environ['PKGSYNC_LOG_MAIN'] = os.path.join(_TEST_ROOT.name, 'initial-main.log')
os.environ['PKGSYNC_SECURE_COOKIES'] = '0'
os.environ.pop('PKGSYNC_SECRET_KEY', None)

import app as backend
from werkzeug.security import check_password_hash, generate_password_hash


class PkgSyncManagerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        backend.app.config.update(TESTING=True)
        backend.app.logger.disabled = True

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = self.temp.name
        self.config = os.path.join(self.root, 'etc', 'pkgsync')
        self.default = os.path.join(self.root, 'etc', 'default', 'pkgsync')
        self.log_dir = os.path.join(self.root, 'var', 'log', 'pkgsync')
        self.log_main = os.path.join(self.root, 'var', 'log', 'pkgsync.log')
        os.makedirs(self.config)
        os.makedirs(os.path.dirname(self.default))
        os.makedirs(self.log_dir)

        backend.CONFIG_DIR = self.config
        backend.DEFAULT_CONF = self.default
        backend.LOG_DIR = self.log_dir
        backend.LOG_MAIN = self.log_main
        backend.USERS_FILE = os.path.join(self.config, 'users.json')
        backend.SECRET_KEY_FILE = os.path.join(self.config, 'secret_key')
        backend.INITIAL_PASSWORD_FILE = os.path.join(self.config, 'initial-password')
        backend.save_users({'admin': generate_password_hash('current-password')})
        self.client = backend.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def login(self, password='current-password'):
        return self.client.post('/login', data={'username': 'admin', 'password': password})

    def test_authentication_version_and_static_files(self):
        self.assertEqual(self.client.get('/api/status').status_code, 401)
        wrong = self.login('incorrect')
        self.assertEqual(wrong.status_code, 200)
        self.assertIn('Usuario o contraseña incorrectos'.encode(), wrong.data)

        response = self.login()
        self.assertEqual(response.status_code, 302)
        cookie = response.headers.get('Set-Cookie', '')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)

        status = self.client.get('/api/status')
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json['version'], '2.24')
        with self.client.get('/') as index:
            self.assertEqual(index.status_code, 200)
            self.assertIn(b'2.24', index.data)
        self.assertEqual(self.client.get('/app.py').status_code, 404)
        self.assertEqual(self.client.get('/wsgi.py').status_code, 404)

    def test_initialization_uses_random_password_and_preserves_users(self):
        os.remove(backend.USERS_FILE)
        self.assertTrue(backend.initialize_users())
        with open(backend.INITIAL_PASSWORD_FILE, encoding='utf-8') as f:
            initial_password = f.read().strip()
        users = backend.load_users()
        self.assertTrue(check_password_hash(users['admin'], initial_password))
        self.assertFalse(check_password_hash(users['admin'], 'pkgsync'))
        self.assertEqual(stat.S_IMODE(os.stat(backend.USERS_FILE).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(backend.INITIAL_PASSWORD_FILE).st_mode), 0o600)

        with open(backend.USERS_FILE, 'rb') as f:
            original_users = f.read()
        self.assertFalse(backend.initialize_users())
        with open(backend.USERS_FILE, 'rb') as f:
            self.assertEqual(f.read(), original_users)

    def test_initialization_migrates_legacy_default_password(self):
        backend.save_users({'admin': generate_password_hash('pkgsync')})
        self.assertTrue(backend.initialize_users())
        with open(backend.INITIAL_PASSWORD_FILE, encoding='utf-8') as f:
            initial_password = f.read().strip()
        users = backend.load_users()
        self.assertTrue(check_password_hash(users['admin'], initial_password))
        self.assertFalse(check_password_hash(users['admin'], 'pkgsync'))
        self.assertFalse(backend.initialize_users())

    def test_corrupt_users_file_fails_closed_without_overwrite(self):
        with open(backend.USERS_FILE, 'w', encoding='utf-8') as f:
            f.write('{invalid')
        with self.assertRaises(RuntimeError):
            backend.load_users()
        response = self.login()
        self.assertEqual(response.status_code, 503)
        with open(backend.USERS_FILE, encoding='utf-8') as f:
            self.assertEqual(f.read(), '{invalid')

    def test_change_password_validates_and_reports_save_errors(self):
        self.login()
        backend._write_private_file(backend.INITIAL_PASSWORD_FILE, 'initial\n')

        short = self.client.post('/api/change-password', json={
            'current_password': 'current-password',
            'new_password': 'short'
        })
        self.assertEqual(short.status_code, 400)
        wrong = self.client.post('/api/change-password', json={
            'current_password': 'wrong',
            'new_password': 'new-password-123'
        })
        self.assertEqual(wrong.status_code, 400)
        invalid_type = self.client.post('/api/change-password', json={
            'current_password': ['current-password'],
            'new_password': 'new-password-123'
        })
        self.assertEqual(invalid_type.status_code, 400)

        with mock.patch.object(backend, 'save_users', side_effect=OSError('disk full')):
            failed = self.client.post('/api/change-password', json={
                'current_password': 'current-password',
                'new_password': 'new-password-123'
            })
        self.assertEqual(failed.status_code, 500)
        self.assertNotIn('success', failed.json)

        changed = self.client.post('/api/change-password', json={
            'current_password': 'current-password',
            'new_password': 'new-password-123'
        })
        self.assertEqual(changed.status_code, 200)
        self.assertFalse(os.path.exists(backend.INITIAL_PASSWORD_FILE))
        users = backend.load_users()
        self.assertTrue(check_password_hash(users['admin'], 'new-password-123'))

        self.client.get('/logout')
        self.assertEqual(self.login('current-password').status_code, 200)
        self.assertEqual(self.login('new-password-123').status_code, 302)

    def test_file_and_log_endpoints_reject_traversal_and_protected_files(self):
        outside = os.path.join(self.root, 'outside.txt')
        with open(outside, 'w', encoding='utf-8') as f:
            f.write('outside-data')
        outside_numeric = os.path.join(self.root, 'outside.1')
        with open(outside_numeric, 'w', encoding='utf-8') as f:
            f.write('keep')
        with open(backend.SECRET_KEY_FILE, 'w', encoding='utf-8') as f:
            f.write('secret')
        with open(backend.INITIAL_PASSWORD_FILE, 'w', encoding='utf-8') as f:
            f.write('initial')
        self.login()

        self.assertEqual(self.client.post('/api/files/read', json={'path': outside}).status_code, 403)
        traversal = os.path.join(self.config, '..', 'escaped.txt')
        self.assertEqual(self.client.post('/api/files/save', json={
            'path': traversal,
            'content': 'escaped'
        }).status_code, 403)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'etc', 'escaped.txt')))
        sibling = self.config + '-evil' + os.sep + 'file'
        self.assertEqual(self.client.post('/api/files/save', json={
            'path': sibling,
            'content': 'escaped'
        }).status_code, 403)
        self.assertEqual(self.client.post('/api/files/delete', json={
            'path': outside_numeric
        }).status_code, 403)
        self.assertTrue(os.path.exists(outside_numeric))

        log_traversal = os.path.join(self.log_dir, '..', '..', '..', 'outside.txt')
        self.assertEqual(self.client.get('/api/log', query_string={'path': log_traversal}).status_code, 403)
        log_sibling = self.log_dir + '-evil' + os.sep + 'file'
        self.assertEqual(self.client.get('/api/log', query_string={'path': log_sibling}).status_code, 403)

        for protected in (backend.USERS_FILE, backend.SECRET_KEY_FILE, backend.INITIAL_PASSWORD_FILE):
            self.assertEqual(self.client.post('/api/files/read', json={'path': protected}).status_code, 403)
            self.assertEqual(self.client.post('/api/files/save', json={
                'path': protected,
                'content': 'overwrite'
            }).status_code, 403)

        link = os.path.join(self.config, 'external-link')
        os.symlink(outside, link)
        self.assertEqual(self.client.post('/api/files/read', json={'path': link}).status_code, 403)
        self.assertEqual(self.client.post('/api/files/save', json={
            'path': link,
            'content': 'overwrite'
        }).status_code, 403)

        musthave = os.path.join(self.config, 'musthave')
        saved = self.client.post('/api/files/save', json={'path': musthave, 'content': 'vim\n'})
        self.assertEqual(saved.status_code, 200)
        read = self.client.post('/api/files/read', json={'path': musthave})
        self.assertEqual(read.status_code, 200)
        self.assertEqual(read.json['content'], 'vim\n')
        default_save = self.client.post('/api/files/save', json={
            'path': self.default,
            'content': 'ENABLE="yes"\n'
        })
        self.assertEqual(default_save.status_code, 200)
        self.assertEqual(self.client.post('/api/files/read', json={
            'path': self.default
        }).status_code, 200)

    def test_delete_only_allows_numeric_files_and_d_fragments(self):
        numeric = os.path.join(self.config, 'musthave.1')
        fragment_dir = os.path.join(self.config, 'musthave.d')
        os.makedirs(fragment_dir)
        fragment = os.path.join(fragment_dir, '10-base')
        regular = os.path.join(self.config, 'musthave')
        for path in (numeric, fragment, regular):
            with open(path, 'w', encoding='utf-8') as f:
                f.write('vim\n')
        self.login()

        self.assertEqual(self.client.post('/api/files/delete', json={'path': numeric}).status_code, 200)
        self.assertEqual(self.client.post('/api/files/delete', json={'path': fragment}).status_code, 200)
        self.assertEqual(self.client.post('/api/files/delete', json={'path': regular}).status_code, 403)
        self.assertTrue(os.path.exists(regular))

    def test_listing_and_backup_exclude_secrets_temp_files_and_symlinks(self):
        musthave = os.path.join(self.config, 'musthave')
        with open(musthave, 'w', encoding='utf-8') as f:
            f.write('vim\n')
        with open(self.default, 'w', encoding='utf-8') as f:
            f.write('ENABLE="yes"\n')
        for filename in ('secret_key', 'initial-password', '.users-temporary', 'ignored.all'):
            with open(os.path.join(self.config, filename), 'w', encoding='utf-8') as f:
                f.write('protected')
        outside = os.path.join(self.root, 'outside.txt')
        with open(outside, 'w', encoding='utf-8') as f:
            f.write('outside')
        os.symlink(outside, os.path.join(self.config, 'external'))
        self.login()

        response = self.client.get('/api/files')
        self.assertEqual(response.status_code, 200)
        paths = {item['path'] for item in response.json['files']}
        self.assertIn(musthave, paths)
        self.assertIn(self.default, paths)
        self.assertEqual(len(paths), 2)

        backup = self.client.get('/api/backup-download')
        self.assertEqual(backup.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(backup.data)) as archive:
            self.assertEqual(archive.namelist(), ['pkgsync/musthave'])
            self.assertEqual(archive.read('pkgsync/musthave'), b'vim\n')

    def test_service_toggle_validates_boolean_and_preserves_configuration(self):
        original = '# comment\nENABLE="yes"\nOTHER=value\n'
        with open(self.default, 'w', encoding='utf-8') as f:
            f.write(original)
        self.login()

        invalid = self.client.post('/api/service-toggle', json={'enabled': 'false'})
        self.assertEqual(invalid.status_code, 400)
        with open(self.default, encoding='utf-8') as f:
            self.assertEqual(f.read(), original)

        disabled = self.client.post('/api/service-toggle', json={'enabled': False})
        self.assertEqual(disabled.status_code, 200)
        with open(self.default, encoding='utf-8') as f:
            content = f.read()
        self.assertIn('# comment', content)
        self.assertIn('ENABLE="no"', content)
        self.assertIn('OTHER=value', content)
        self.assertFalse(self.client.get('/api/service-status').json['enabled'])

    def test_service_status_fails_closed_when_configuration_is_missing_or_invalid(self):
        self.login()
        self.assertFalse(self.client.get('/api/service-status').json['enabled'])
        with open(self.default, 'w', encoding='utf-8') as f:
            f.write('CONFIGURATION_WITHOUT_ENABLE=true\n')
        self.assertFalse(self.client.get('/api/service-status').json['enabled'])

    def test_run_command_validates_json_and_preserves_v223_flags(self):
        self.login()
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout='ok')
        with mock.patch.object(backend.subprocess, 'run', return_value=completed) as run:
            minimized = self.client.post('/api/run', json={'flag': 'musthave-minimize'})
            self.assertEqual(minimized.status_code, 200)
            self.assertEqual(run.call_args.args[0], ['musthave-minimize'])

            run.reset_mock()
            base = self.client.post('/api/run', json={'flag': '-b'})
            self.assertEqual(base.status_code, 200)
            self.assertEqual(run.call_args.args[0], ['pkgsync', '-b'])

            run.reset_mock()
            self.assertEqual(self.client.post('/api/run', json={'flag': '--invalid'}).status_code, 400)
            self.assertEqual(self.client.post('/api/run', json={'flag': ['-t']}).status_code, 400)
            self.assertEqual(self.client.post('/api/run', json=['-t']).status_code, 400)
            run.assert_not_called()

    def test_run_stream_outputs_sse_and_exit_code(self):
        bin_dir = os.path.join(self.root, 'bin')
        os.makedirs(bin_dir)
        executable = os.path.join(bin_dir, 'pkgsync')
        with open(executable, 'w', encoding='utf-8') as f:
            f.write('#!/bin/sh\nprintf "first line\\nsecond line\\n"\n')
        os.chmod(executable, 0o755)
        self.login()

        with mock.patch.dict(os.environ, {'PATH': bin_dir + os.pathsep + os.environ['PATH']}):
            response = self.client.get('/api/run-stream?flag=-t')
        self.assertEqual(response.status_code, 200)
        events = [
            json.loads(line[len('data: '):])
            for line in response.data.decode().splitlines()
            if line.startswith('data: ')
        ]
        output = [event['text'] for event in events if event['type'] == 'output']
        self.assertEqual(output, ['first line', 'second line'])
        end = [event for event in events if event['type'] == 'end']
        self.assertEqual(len(end), 1)
        self.assertEqual(end[0]['exit_code'], 0)
        self.assertEqual(self.client.get('/api/run-stream?flag=--invalid').status_code, 400)

    def test_secret_key_is_persistent_private_and_race_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            secret_file = os.path.join(temp, 'secret_key')
            with mock.patch.object(backend, 'CONFIG_DIR', temp), \
                    mock.patch.object(backend, 'SECRET_KEY_FILE', secret_file), \
                    mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('PKGSYNC_SECRET_KEY', None)
                workers = 6
                barrier = threading.Barrier(workers)

                def create_key(_):
                    barrier.wait()
                    return backend.load_secret_key()

                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    keys = list(executor.map(create_key, range(workers)))
                self.assertEqual(len(set(keys)), 1)
                self.assertGreaterEqual(len(keys[0]), 32)
                self.assertEqual(backend.load_secret_key(), keys[0])
                self.assertEqual(stat.S_IMODE(os.stat(secret_file).st_mode), 0o600)
                self.assertEqual([name for name in os.listdir(temp) if name.startswith('.secret-')], [])


if __name__ == '__main__':
    unittest.main()
