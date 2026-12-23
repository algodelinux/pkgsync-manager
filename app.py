#!/usr/bin/env python3
"""
PkgSync Web App v2.23 Gunicorn Edition - Servidor Backend Flask
- Diseñado para ejecutarse vía WSGI (Gunicorn)
- Persistencia real de credenciales en /etc/pkgsync/users.json
- Escucha en loopback en producción
- Control de habilitación vía ENABLE="yes"/"no" en /etc/default/pkgsync
"""

import fcntl
import io
import json
import os
import pty
import re
import secrets
import select
import stat
import subprocess
import tempfile
import threading
import zipfile
from contextlib import contextmanager
from functools import wraps

from flask import Flask, request, jsonify, send_file, send_from_directory, Response, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.abspath(os.environ.get('PKGSYNC_CONFIG_DIR', '/etc/pkgsync'))
DEFAULT_CONF = os.path.abspath(os.environ.get('PKGSYNC_DEFAULT_CONF', '/etc/default/pkgsync'))
LOG_DIR = os.path.abspath(os.environ.get('PKGSYNC_LOG_DIR', '/var/log/pkgsync'))
LOG_MAIN = os.path.abspath(os.environ.get('PKGSYNC_LOG_MAIN', '/var/log/pkgsync.log'))
USERS_FILE = os.path.join(CONFIG_DIR, 'users.json')
SECRET_KEY_FILE = os.path.join(CONFIG_DIR, '.secret_key')
PKGSYNC_COMMAND = os.environ.get('PKGSYNC_COMMAND', 'pkgsync')
RUN_LOCK_FILE = os.path.abspath(os.environ.get('PKGSYNC_RUN_LOCK_FILE', '/var/lock/pkgsync-manager.run'))
VALID_FLAGS = frozenset(['', 'none', 'sync', '-tmusthave', '-tmayhave', '-tmaynothave', '-t', '-s', '-sn', '-tr'])
RUN_LOCK = threading.Lock()


@contextmanager
def exclusive_lock(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'a+', encoding='utf-8') as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def acquire_run_lock():
    if not RUN_LOCK.acquire(blocking=False):
        return None
    lock_file = None
    try:
        os.makedirs(os.path.dirname(RUN_LOCK_FILE), exist_ok=True)
        lock_file = open(RUN_LOCK_FILE, 'a+', encoding='utf-8')
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_file
    except BlockingIOError:
        if lock_file is not None:
            lock_file.close()
        RUN_LOCK.release()
        return None
    except Exception:
        if lock_file is not None:
            lock_file.close()
        RUN_LOCK.release()
        raise


def release_run_lock(lock_file):
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    finally:
        lock_file.close()
        RUN_LOCK.release()


def read_secret_key():
    with open(SECRET_KEY_FILE, 'r', encoding='utf-8') as key_file:
        key = key_file.read().strip()
    os.chmod(SECRET_KEY_FILE, 0o600)
    if len(key) < 32:
        raise RuntimeError('La clave de sesión almacenada no es válida')
    return key


def load_secret_key():
    if os.environ.get('PKGSYNC_SECRET_KEY'):
        key = os.environ['PKGSYNC_SECRET_KEY']
        if len(key) < 32:
            raise RuntimeError('PKGSYNC_SECRET_KEY debe tener al menos 32 caracteres')
        return key
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with exclusive_lock(SECRET_KEY_FILE + '.lock'):
        try:
            return read_secret_key()
        except FileNotFoundError:
            key = secrets.token_urlsafe(48)
            fd = os.open(SECRET_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as key_file:
                key_file.write(key + '\n')
            return key


app = Flask(__name__, static_folder=None)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('PKGSYNC_SECURE_COOKIES', '0') == '1'
)
app.secret_key = load_secret_key()

LOGIN_HTML = """<!DOCTYPE html>
<html lang="es" class="h-full bg-slate-950 text-slate-100">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PkgSync - Iniciar Sesión</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
</head>
<body class="h-full flex items-center justify-center bg-slate-950 font-sans p-4">
  <div class="bg-slate-900 border border-slate-800 rounded-2xl p-8 max-w-md w-full shadow-2xl space-y-6">
    <div class="text-center space-y-2">
      <div class="w-16 h-16 rounded-2xl bg-cyan-600/20 border border-cyan-500/30 flex items-center justify-center text-cyan-400 text-3xl font-bold mx-auto">
        <i class="fa-solid fa-boxes-packing"></i>
      </div>
      <h1 class="text-2xl font-bold text-slate-100">PkgSync Web GUI</h1>
      <p class="text-xs text-slate-400">Inicia sesión para acceder al sistema</p>
    </div>
    {% ERROR_BLOCK %}
    <form method="POST" class="space-y-4">
      <div>
        <label class="block text-xs font-semibold text-slate-300 mb-1.5">Usuario</label>
        <div class="relative">
          <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500 text-xs">
            <i class="fa-solid fa-user"></i>
          </span>
          <input type="text" name="username" required autofocus class="w-full bg-slate-950 border border-slate-700 text-slate-100 text-xs rounded-xl pl-9 pr-3 py-2.5 focus:outline-none focus:border-cyan-500">
        </div>
      </div>
      <div>
        <label class="block text-xs font-semibold text-slate-300 mb-1.5">Contraseña</label>
        <div class="relative">
          <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500 text-xs">
            <i class="fa-solid fa-lock"></i>
          </span>
          <input type="password" name="password" required class="w-full bg-slate-950 border border-slate-700 text-slate-100 text-xs rounded-xl pl-9 pr-3 py-2.5 focus:outline-none focus:border-cyan-500">
        </div>
      </div>
      <button type="submit" class="w-full bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs py-3 rounded-xl transition shadow-lg flex items-center justify-center gap-2">
        <i class="fa-solid fa-right-to-bracket"></i> Iniciar Sesión
      </button>
    </form>
  </div>
</body>
</html>"""

def atomic_write_text(path, content, mode=0o644):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        pass
    fd, temporary_path = tempfile.mkstemp(prefix='.pkgsync-', dir=directory, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary_path, mode)
        os.replace(temporary_path, path)
    finally:
        if os.path.exists(temporary_path):
            os.unlink(temporary_path)


def load_users():
    try:
        with open(USERS_FILE, 'r', encoding='utf-8') as users_file:
            users = json.load(users_file)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError) as error:
        app.logger.error('No se pudo leer el fichero de usuarios: %s', error)
        return {}
    if not isinstance(users, dict):
        app.logger.error('El fichero de usuarios no contiene un objeto JSON')
        return {}
    return {
        username: password_hash
        for username, password_hash in users.items()
        if isinstance(username, str) and isinstance(password_hash, str)
    }


def save_users(users_dict):
    atomic_write_text(USERS_FILE, json.dumps(users_dict, indent=2) + '\n', 0o600)


def canonical_path(path):
    if not isinstance(path, str) or not path:
        return None
    try:
        return os.path.realpath(os.path.abspath(path))
    except (OSError, TypeError, ValueError):
        return None


def path_within(path, directory):
    path = canonical_path(path)
    directory = canonical_path(directory)
    if not path or not directory:
        return False
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:
        return False


def protected_path(path):
    path = canonical_path(path)
    if not path:
        return True
    protected = {
        canonical_path(USERS_FILE),
        canonical_path(USERS_FILE + '.lock'),
        canonical_path(SECRET_KEY_FILE),
        canonical_path(SECRET_KEY_FILE + '.lock')
    }
    return path in protected or os.path.basename(path) == 'users.json' or path.endswith('.all')


def editable_path(path, allow_default=True):
    path = canonical_path(path)
    if not path or protected_path(path):
        return None
    if allow_default and path == canonical_path(DEFAULT_CONF):
        return path
    if path != canonical_path(CONFIG_DIR) and path_within(path, CONFIG_DIR):
        return path
    return None


def json_object():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session or not session['logged_in']:
            if request.path.startswith('/api/'):
                return jsonify({'error': 'No autorizado. Inicie sesión.', 'redirect': '/login'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('index'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        users = load_users()
        password_hash = users.get(username)
        try:
            valid_password = password_hash is not None and check_password_hash(password_hash, password)
        except (TypeError, ValueError):
            valid_password = False
        if valid_password:
            session['logged_in'] = True
            session['user'] = username
            return redirect(url_for('index'))
        error = "Usuario o contraseña incorrectos."

    err_block = f'<div class="bg-rose-950/60 border border-rose-800/80 text-rose-300 px-4 py-3 rounded-xl text-xs flex items-center gap-2"><i class="fa-solid fa-circle-exclamation text-rose-400"></i><span>{error}</span></div>' if error else ''
    return LOGIN_HTML.replace('{% ERROR_BLOCK %}', err_block)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/api/change-password', methods=['POST'])
@login_required
def change_password():
    data = json_object()
    if data is None:
        return jsonify({'error': 'Se requiere un objeto JSON'}), 400
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        return jsonify({'error': 'Las contraseñas deben ser texto'}), 400
    if not current_password or not new_password:
        return jsonify({'error': 'Todos los campos son obligatorios'}), 400
    if len(new_password) < 8:
        return jsonify({'error': 'La nueva contraseña debe tener al menos 8 caracteres'}), 400

    username = session.get('user')
    try:
        with exclusive_lock(USERS_FILE + '.lock'):
            users = load_users()
            password_hash = users.get(username)
            try:
                valid_password = password_hash is not None and check_password_hash(password_hash, current_password)
            except (TypeError, ValueError):
                valid_password = False
            if not valid_password:
                return jsonify({'error': 'La contraseña actual es incorrecta'}), 400
            users[username] = generate_password_hash(new_password)
            save_users(users)
    except OSError as error:
        app.logger.error('No se pudo guardar la contraseña: %s', error)
        return jsonify({'error': 'No se pudo guardar la contraseña'}), 500
    return jsonify({'success': True, 'message': 'Contraseña actualizada y guardada permanentemente'})

# --- LÓGICA DE LECTURA Y ESCRITURA ESTRICTA DE ENABLE="yes"/"no" ---
def get_service_enabled():
    """Lee exclusivamente la variable ENABLE en /etc/default/pkgsync."""
    if not os.path.exists(DEFAULT_CONF):
        return True
    try:
        with open(DEFAULT_CONF, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            
        # Coincidencia estricta con ENABLE= (evitando comentarios '#' o prefijos como PKGSYNC_ENABLE)
        match = re.search(r'^[ \t]*ENABLE[ \t]*=[ \t]*["\']?(yes|no|true|false|1|0)["\']?', content, re.MULTILINE | re.IGNORECASE)
        if match:
            val = match.group(1).lower()
            return val in ['yes', 'true', '1']
    except Exception as e:
        print(f"Error leyendo {DEFAULT_CONF}: {e}")
    return True

@app.route('/api/service-status', methods=['GET'])
@login_required
def service_status():
    return jsonify({'enabled': get_service_enabled()})

@app.route('/api/service-toggle', methods=['POST'])
@login_required
def service_toggle():
    data = json_object()
    if data is None or type(data.get('enabled')) is not bool:
        return jsonify({'error': 'El campo enabled debe ser booleano'}), 400
    enable = data['enabled']

    try:
        content = ''
        if os.path.exists(DEFAULT_CONF):
            with open(DEFAULT_CONF, 'r', encoding='utf-8', errors='ignore') as default_file:
                content = default_file.read()
        target_val = 'yes' if enable else 'no'
        pattern = r'^[ \t]*ENABLE[ \t]*=.*$'
        if re.search(pattern, content, re.MULTILINE):
            content = re.sub(pattern, f'ENABLE="{target_val}"', content, flags=re.MULTILINE)
        else:
            if content and not content.endswith('\n'):
                content += '\n'
            content += f'ENABLE="{target_val}"\n'
        atomic_write_text(DEFAULT_CONF, content)
        return jsonify({'success': True, 'enabled': enable})
    except OSError as error:
        app.logger.error('No se pudo modificar la configuración: %s', error)
        return jsonify({'error': 'No se pudo modificar la configuración'}), 500

@app.route('/')
@login_required
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.after_request
def security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    return response

@app.route('/api/status', methods=['GET'])
@login_required
def status():
    return jsonify({
        'status': 'online',
        'mode': 'gunicorn_production',
        'version': '2.23',
        'user': session.get('user', 'admin'),
        'config_dir': CONFIG_DIR,
        'default_conf': DEFAULT_CONF,
        'log_dir': LOG_DIR,
        'log_main': LOG_MAIN,
        'enabled': get_service_enabled()
    })

def read_default_log():
    path = canonical_path(os.path.join(LOG_DIR, 'removefromlists.log'))
    if not path or not path_within(path, LOG_DIR) or not os.path.isfile(path):
        return ''
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as log_file:
            return log_file.read()
    except OSError:
        return 'No se pudo leer el fichero de log.'


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


@app.route('/api/run-stream', methods=['GET'])
@login_required
def run_stream():
    flag = request.args.get('flag', '-t')
    if flag not in VALID_FLAGS:
        return jsonify({'error': 'Bandera no válida'}), 400
    lock_file = acquire_run_lock()
    if lock_file is None:
        return jsonify({'error': 'Ya hay una ejecución de pkgsync en curso'}), 409

    def generate():
        master_fd = None
        slave_fd = None
        process = None
        try:
            master_fd, slave_fd = pty.openpty()
            cmd = [PKGSYNC_COMMAND]
            if flag and flag not in ['', 'none', 'sync']:
                cmd.append(flag)
            env = dict(os.environ)
            env['TERM'] = 'xterm-256color'
            env['PYTHONUNBUFFERED'] = '1'
            process = subprocess.Popen(
                cmd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True
            )
            os.close(slave_fd)
            slave_fd = None
            buffer = ''
            while True:
                readable, _, _ = select.select([master_fd], [], [], 0.05)
                if master_fd in readable:
                    try:
                        data = os.read(master_fd, 1024)
                    except OSError:
                        break
                    if not data:
                        break
                    buffer += data.decode('utf-8', errors='replace')
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        payload = json.dumps({'type': 'output', 'text': line.replace('\r', '')})
                        yield f'data: {payload}\n\n'
                elif buffer:
                    payload = json.dumps({'type': 'output', 'text': buffer.replace('\r', '')})
                    yield f'data: {payload}\n\n'
                    buffer = ''
                if process.poll() is not None and not readable:
                    break
            if buffer:
                payload = json.dumps({'type': 'output', 'text': buffer.replace('\r', '')})
                yield f'data: {payload}\n\n'
            return_code = process.wait()
            end_payload = json.dumps({
                'type': 'end',
                'exit_code': return_code,
                'log_content': read_default_log()
            })
            yield f'data: {end_payload}\n\n'
        except GeneratorExit:
            raise
        except Exception as error:
            app.logger.error('Error ejecutando pkgsync: %s', error)
            error_payload = json.dumps({'type': 'error', 'text': 'Error en la ejecución de pkgsync'})
            yield f'data: {error_payload}\n\n'
        finally:
            for descriptor in (slave_fd, master_fd):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            try:
                stop_process(process)
            finally:
                release_run_lock(lock_file)

    response = Response(generate(), mimetype='text/event-stream')
    response.headers['Cache-Control'] = 'no-cache, no-transform'
    response.headers['X-Accel-Buffering'] = 'no'
    response.headers['Connection'] = 'keep-alive'
    return response


@app.route('/api/run', methods=['POST'])
@login_required
def run_command():
    data = json_object()
    if data is None:
        return jsonify({'error': 'Se requiere un objeto JSON'}), 400
    flag = data.get('flag', '-t')
    if not isinstance(flag, str) or flag not in VALID_FLAGS:
        return jsonify({'error': 'Bandera no válida'}), 400
    lock_file = acquire_run_lock()
    if lock_file is None:
        return jsonify({'error': 'Ya hay una ejecución de pkgsync en curso'}), 409
    try:
        env = dict(os.environ)
        env['TERM'] = 'xterm-256color'
        cmd = [PKGSYNC_COMMAND]
        if flag and flag not in ['', 'none', 'sync']:
            cmd.append(flag)
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            timeout=int(os.environ.get('PKGSYNC_TIMEOUT', '3600'))
        )
        return jsonify({
            'success': True,
            'exit_code': result.returncode,
            'cmd_output': result.stdout,
            'log_content': read_default_log()
        })
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'La ejecución de pkgsync superó el tiempo máximo'}), 504
    except OSError as error:
        app.logger.error('Error ejecutando pkgsync: %s', error)
        return jsonify({'error': 'No se pudo ejecutar pkgsync'}), 500
    finally:
        release_run_lock(lock_file)


@app.route('/api/logs/list', methods=['GET'])
@login_required
def list_logs():
    logs = []
    seen = set()
    main_path = canonical_path(LOG_MAIN)
    if main_path and os.path.isfile(main_path) and not os.path.islink(LOG_MAIN):
        logs.append({'path': main_path, 'name': main_path})
        seen.add(main_path)
    if os.path.isdir(LOG_DIR):
        for root, dirs, filenames in os.walk(LOG_DIR, followlinks=False):
            dirs[:] = sorted(
                directory for directory in dirs
                if not os.path.islink(os.path.join(root, directory))
            )
            for filename in sorted(filenames):
                full_path = os.path.join(root, filename)
                path = canonical_path(full_path)
                if (
                    path and path not in seen and path_within(path, LOG_DIR)
                    and os.path.isfile(full_path) and not os.path.islink(full_path)
                ):
                    logs.append({'path': path, 'name': path})
                    seen.add(path)
    if not logs:
        logs = [
            {'path': os.path.join(LOG_DIR, 'removefromlists.log'), 'name': os.path.join(LOG_DIR, 'removefromlists.log')},
            {'path': LOG_MAIN, 'name': LOG_MAIN}
        ]
    return jsonify({'logs': logs})


@app.route('/api/log', methods=['GET'])
@login_required
def get_log():
    requested_path = request.args.get('path', os.path.join(LOG_DIR, 'removefromlists.log'))
    path = canonical_path(requested_path)
    allowed = path == canonical_path(LOG_MAIN) or (
        path and path != canonical_path(LOG_DIR) and path_within(path, LOG_DIR)
    )
    if not allowed:
        return jsonify({'error': 'Ruta de log no permitida'}), 403
    if not os.path.isfile(path):
        return jsonify({'content': f'El fichero {path} aún no existe o no se ha generado.', 'path': path})
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as log_file:
            content = log_file.read()
        return jsonify({'content': content, 'path': path})
    except OSError as error:
        app.logger.error('No se pudo leer el log: %s', error)
        return jsonify({'error': 'No se pudo leer el fichero de log', 'path': path}), 500


@app.route('/api/files', methods=['GET'])
@login_required
def list_files():
    files = []
    default_path = editable_path(DEFAULT_CONF)
    if default_path and os.path.isfile(default_path):
        files.append({'path': default_path, 'name': default_path, 'category': 'config'})
    if os.path.isdir(CONFIG_DIR):
        for root, dirs, filenames in os.walk(CONFIG_DIR, followlinks=False):
            dirs[:] = sorted(
                directory for directory in dirs
                if not os.path.islink(os.path.join(root, directory))
            )
            for filename in sorted(filenames):
                full_path = os.path.join(root, filename)
                path = editable_path(full_path, allow_default=False)
                if path and os.path.isfile(full_path) and not os.path.islink(full_path):
                    files.append({
                        'path': path,
                        'name': path,
                        'rel': os.path.relpath(path, CONFIG_DIR),
                        'category': 'list'
                    })
    return jsonify({'files': files})


@app.route('/api/files/read', methods=['POST'])
@login_required
def read_file():
    data = json_object()
    if data is None:
        return jsonify({'error': 'Se requiere un objeto JSON'}), 400
    path = editable_path(data.get('path'))
    if not path:
        return jsonify({'error': 'Ruta de archivo no permitida'}), 403
    if not os.path.isfile(path):
        return jsonify({'error': 'Fichero no encontrado'}), 404
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as input_file:
            content = input_file.read()
        return jsonify({'content': content, 'path': path})
    except OSError as error:
        app.logger.error('No se pudo leer el archivo: %s', error)
        return jsonify({'error': 'No se pudo leer el archivo'}), 500


@app.route('/api/files/save', methods=['POST'])
@login_required
def save_file():
    data = json_object()
    if data is None:
        return jsonify({'error': 'Se requiere un objeto JSON'}), 400
    content = data.get('content', '')
    if not isinstance(content, str):
        return jsonify({'error': 'El contenido debe ser texto'}), 400
    path = editable_path(data.get('path'))
    if not path:
        return jsonify({'error': 'Ruta de archivo no permitida'}), 403
    try:
        atomic_write_text(path, content)
        return jsonify({'success': True, 'path': path})
    except OSError as error:
        app.logger.error('No se pudo guardar el archivo: %s', error)
        return jsonify({'error': 'No se pudo guardar el archivo'}), 500


@app.route('/api/files/delete', methods=['POST'])
@login_required
def delete_file():
    data = json_object()
    if data is None:
        return jsonify({'error': 'Se requiere un objeto JSON'}), 400
    requested_path = data.get('path')
    path = editable_path(requested_path, allow_default=False)
    if not path or not isinstance(requested_path, str) or os.path.islink(requested_path):
        return jsonify({'error': 'Ruta de fichero no permitida'}), 403
    filename = os.path.basename(path)
    extension = filename.rsplit('.', 1)[-1] if '.' in filename else ''
    is_numeric_ext = extension.isdigit()
    is_in_d_dir = os.path.basename(os.path.dirname(path)).endswith('.d')
    if not (is_in_d_dir or is_numeric_ext):
        return jsonify({'error': 'Solo se permite eliminar fragmentos dentro de directorios .d o ficheros con extensión numérica'}), 403
    try:
        if not os.path.lexists(path):
            return jsonify({'error': 'Fichero no encontrado'}), 404
        if not os.path.isfile(path):
            return jsonify({'error': 'Ruta de fichero no permitida'}), 403
        os.remove(path)
        return jsonify({'success': True})
    except OSError as error:
        app.logger.error('No se pudo eliminar el archivo: %s', error)
        return jsonify({'error': 'No se pudo eliminar el archivo'}), 500


@app.route('/api/backup-download', methods=['GET', 'POST'])
@app.route('/api/backup', methods=['GET', 'POST'])
@login_required
def backup_download():
    try:
        memory_file = io.BytesIO()
        with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            if os.path.isdir(CONFIG_DIR):
                for root, dirs, files in os.walk(CONFIG_DIR, followlinks=False):
                    dirs[:] = sorted(
                        directory for directory in dirs
                        if not os.path.islink(os.path.join(root, directory))
                    )
                    for filename in files:
                        full_path = os.path.join(root, filename)
                        path = editable_path(full_path, allow_default=False)
                        if not path or not os.path.isfile(full_path) or os.path.islink(full_path):
                            continue
                        relative_path = os.path.relpath(path, CONFIG_DIR)
                        zip_file.write(path, os.path.join('pkgsync', relative_path))
        memory_file.seek(0)
        return send_file(
            memory_file,
            mimetype='application/zip',
            as_attachment=True,
            download_name='pkgsync_backup.zip'
        )
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        app.logger.error('No se pudo generar la copia: %s', error)
        return jsonify({'error': 'No se pudo generar la copia de seguridad'}), 500


if __name__ == '__main__':
    print('==================================================')
    print(' PkgSync Web Server v2.23 Gunicorn Edition')
    print(' Modo de desarrollo: flask run o python3 app.py')
    print(' Para producción usa: gunicorn -w 3 -b 127.0.0.1:5000 wsgi:app')
    print('==================================================')
    app.run(host=os.environ.get('PKGSYNC_HOST', '127.0.0.1'), port=5000, debug=False)
