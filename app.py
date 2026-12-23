#!/usr/bin/env python3
"""
PkgSync Web App v2.24 Gunicorn Edition - Servidor Backend Flask
- Diseñado para ejecutarse vía WSGI (Gunicorn)
- Persistencia real de credenciales en /etc/pkgsync/users.json
- Conexiones de red habilitadas en producción
- Control de habilitación vía ENABLE="yes"/"no" en /etc/default/pkgsync
"""

import os
import pty
import subprocess
import zipfile
import io
import json
import select
import re
import fcntl
import secrets
import sys
import tempfile
from functools import wraps
from flask import Flask, request, jsonify, send_file, send_from_directory, Response, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.abspath(os.environ.get('PKGSYNC_CONFIG_DIR', '/etc/pkgsync'))
DEFAULT_CONF = os.path.abspath(os.environ.get('PKGSYNC_DEFAULT_CONF', '/etc/default/pkgsync'))
LOG_DIR = os.path.abspath(os.environ.get('PKGSYNC_LOG_DIR', '/var/log/pkgsync'))
LOG_MAIN = os.path.abspath(os.environ.get('PKGSYNC_LOG_MAIN', '/var/log/pkgsync.log'))
USERS_FILE = os.path.join(CONFIG_DIR, 'users.json')
SECRET_KEY_FILE = os.path.join(CONFIG_DIR, 'secret_key')
INITIAL_PASSWORD_FILE = os.path.join(CONFIG_DIR, 'initial-password')
PROTECTED_FILENAMES = frozenset({'users.json', 'secret_key', 'initial-password', '.init.lock'})
PROTECTED_PREFIXES = ('.users-', '.private-', '.secret-')
VALID_FLAGS = frozenset({'', 'none', 'sync', '-tmusthave', '-tmayhave', '-tmaynothave', '-t', '-s', '-sn', '-tr', '-b', 'musthave-minimize'})


def _read_secret_key():
    with open(SECRET_KEY_FILE, 'r', encoding='utf-8') as f:
        key = f.read().strip()
    if len(key) < 32:
        raise RuntimeError(f'Clave de sesión no válida en {SECRET_KEY_FILE}')
    return key


def load_secret_key():
    env_key = os.environ.get('PKGSYNC_SECRET_KEY')
    if env_key:
        if len(env_key) < 32:
            raise RuntimeError('PKGSYNC_SECRET_KEY debe tener al menos 32 caracteres')
        return env_key
    os.makedirs(CONFIG_DIR, exist_ok=True)
    try:
        return _read_secret_key()
    except FileNotFoundError:
        pass
    key = secrets.token_urlsafe(48)
    fd, temp_path = tempfile.mkstemp(prefix='.secret-', dir=CONFIG_DIR, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, 0o600)
        try:
            os.link(temp_path, SECRET_KEY_FILE)
        except FileExistsError:
            return _read_secret_key()
        return key
    finally:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass


app = Flask(__name__, static_folder=None)
app.secret_key = load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('PKGSYNC_SECURE_COOKIES') == '1'
)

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

def load_users():
    try:
        with open(USERS_FILE, 'r', encoding='utf-8') as f:
            users = json.load(f)
    except FileNotFoundError:
        raise RuntimeError('No hay usuarios configurados') from None
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError('No se pudieron cargar los usuarios') from exc
    if not isinstance(users, dict) or not users or not all(
        isinstance(username, str) and isinstance(password_hash, str)
        for username, password_hash in users.items()
    ):
        raise RuntimeError('Formato de usuarios no válido')
    return users


def save_users(users_dict):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix='.users-', dir=CONFIG_DIR, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(users_dict, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, USERS_FILE)
    except Exception:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise


def _write_private_file(path, content):
    fd, temp_path = tempfile.mkstemp(prefix='.private-', dir=os.path.dirname(path), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise


def initialize_users():
    os.makedirs(CONFIG_DIR, exist_ok=True)
    lock_path = os.path.join(CONFIG_DIR, '.init.lock')
    with open(lock_path, 'a+', encoding='utf-8') as lock:
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if os.path.exists(USERS_FILE):
            users = load_users()
            if 'admin' not in users:
                return False
            try:
                legacy_password = check_password_hash(users['admin'], 'pkgsync')
            except (TypeError, ValueError) as exc:
                raise RuntimeError('Hash de contraseña no válido') from exc
            if not legacy_password:
                return False
            password = secrets.token_urlsafe(18)
            _write_private_file(INITIAL_PASSWORD_FILE, password + '\n')
            users['admin'] = generate_password_hash(password)
            save_users(users)
            return True
        password = secrets.token_urlsafe(18)
        _write_private_file(INITIAL_PASSWORD_FILE, password + '\n')
        save_users({'admin': generate_password_hash(password)})
        return True


def _is_within(path, directory):
    try:
        return os.path.commonpath((path, directory)) == directory
    except ValueError:
        return False


def resolve_config_path(path, allow_default=False):
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        raise ValueError('Ruta no válida')
    candidate = os.path.realpath(path)
    config_root = os.path.realpath(CONFIG_DIR)
    if allow_default and candidate == os.path.realpath(DEFAULT_CONF):
        return candidate
    if candidate == config_root or not _is_within(candidate, config_root):
        raise ValueError('Ruta fuera de la configuración permitida')
    filename = os.path.basename(candidate)
    if filename in PROTECTED_FILENAMES or filename.startswith(PROTECTED_PREFIXES) or candidate.endswith('.all'):
        raise ValueError('Fichero protegido')
    return candidate


def resolve_log_path(path):
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        raise ValueError('Ruta no válida')
    candidate = os.path.realpath(path)
    log_root = os.path.realpath(LOG_DIR)
    if candidate != os.path.realpath(LOG_MAIN) and (
        candidate == log_root or not _is_within(candidate, log_root)
    ):
        raise ValueError('Ruta de log no permitida')
    return candidate


def iter_config_files():
    if not os.path.isdir(CONFIG_DIR):
        return
    for root, dirs, filenames in os.walk(CONFIG_DIR):
        dirs.sort()
        for filename in sorted(filenames):
            try:
                path = resolve_config_path(os.path.join(root, filename))
            except ValueError:
                continue
            if os.path.isfile(path):
                yield path


def read_default_log():
    path = os.path.join(LOG_DIR, 'removefromlists.log')
    try:
        resolved = resolve_log_path(path)
        if not os.path.isfile(resolved):
            return ''
        with open(resolved, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except (OSError, ValueError):
        return 'No se pudo leer el fichero de log.'


def command_for_flag(flag):
    if flag == 'musthave-minimize':
        return ['musthave-minimize']
    cmd = ['pkgsync']
    if flag and flag not in ('', 'none', 'sync'):
        cmd.append(flag)
    return cmd


def request_json():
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

def render_login(error=None, status=200):
    err_block = f'<div class="bg-rose-950/60 border border-rose-800/80 text-rose-300 px-4 py-3 rounded-xl text-xs flex items-center gap-2"><i class="fa-solid fa-circle-exclamation text-rose-400"></i><span>{error}</span></div>' if error else ''
    return LOGIN_HTML.replace('{% ERROR_BLOCK %}', err_block), status


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('index'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        try:
            users = load_users()
        except RuntimeError:
            app.logger.exception('No se pudieron cargar los usuarios')
            return render_login('No se pudo verificar el acceso. Revise la inicialización del servicio.', 503)

        try:
            valid = username in users and check_password_hash(users[username], password)
        except (TypeError, ValueError):
            valid = False
        if valid:
            session.clear()
            session['logged_in'] = True
            session['user'] = username
            return redirect(url_for('index'))
        error = 'Usuario o contraseña incorrectos.'

    return render_login(error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/api/change-password', methods=['POST'])
@login_required
def change_password():
    data = request_json() or {}
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        return jsonify({'error': 'Las contraseñas deben ser texto'}), 400
    current_password = current_password.strip()
    new_password = new_password.strip()

    if not current_password or not new_password:
        return jsonify({'error': 'Todos los campos son obligatorios'}), 400

    username = session.get('user')
    try:
        users = load_users()
    except RuntimeError:
        app.logger.exception('No se pudieron cargar los usuarios')
        return jsonify({'error': 'No se pudieron cargar los usuarios'}), 500

    try:
        valid = username in users and check_password_hash(users[username], current_password)
    except (TypeError, ValueError):
        valid = False
    if not valid:
        return jsonify({'error': 'La contraseña actual es incorrecta'}), 400

    if len(new_password) < 12:
        return jsonify({'error': 'La nueva contraseña debe tener al menos 12 caracteres'}), 400

    users[username] = generate_password_hash(new_password)
    try:
        save_users(users)
    except OSError:
        app.logger.exception('No se pudo guardar la contraseña')
        return jsonify({'error': 'No se pudo guardar la contraseña'}), 500
    try:
        os.remove(INITIAL_PASSWORD_FILE)
    except FileNotFoundError:
        pass
    except OSError:
        app.logger.warning('No se pudo eliminar la contraseña inicial', exc_info=True)
    return jsonify({'success': True, 'message': 'Contraseña actualizada y guardada permanentemente'})

# --- LÓGICA DE LECTURA Y ESCRITURA ESTRICTA DE ENABLE="yes"/"no" ---
def get_service_enabled():
    """Lee exclusivamente la variable ENABLE en /etc/default/pkgsync."""
    if not os.path.exists(DEFAULT_CONF):
        return False
    try:
        with open(DEFAULT_CONF, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        match = re.search(r'^[ \t]*ENABLE[ \t]*=[ \t]*["\']?(yes|no|true|false|1|0)["\']?', content, re.MULTILINE | re.IGNORECASE)
        if match:
            val = match.group(1).lower()
            return val in ['yes', 'true', '1']
    except OSError as e:
        print(f"Error leyendo {DEFAULT_CONF}: {e}")
    return False

@app.route('/api/service-status', methods=['GET'])
@login_required
def service_status():
    return jsonify({'enabled': get_service_enabled()})

@app.route('/api/service-toggle', methods=['POST'])
@login_required
def service_toggle():
    data = request_json() or {}
    enable = data.get('enabled')
    if not isinstance(enable, bool):
        return jsonify({'error': 'El valor enabled debe ser booleano'}), 400

    try:
        content = ""
        if os.path.exists(DEFAULT_CONF):
            with open(DEFAULT_CONF, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

        target_val = "yes" if enable else "no"
        pattern = r'^[ \t]*ENABLE[ \t]*=.*$'

        if re.search(pattern, content, re.MULTILINE):
            content = re.sub(pattern, f'ENABLE="{target_val}"', content, flags=re.MULTILINE)
        else:
            if content and not content.endswith('\n'):
                content += '\n'
            content += f'ENABLE="{target_val}"\n'

        os.makedirs(os.path.dirname(DEFAULT_CONF), exist_ok=True)
        with open(DEFAULT_CONF, 'w', encoding='utf-8') as f:
            f.write(content)

        return jsonify({'success': True, 'enabled': enable})
    except OSError:
        app.logger.exception('No se pudo modificar la configuración del servicio')
        return jsonify({'error': 'No se pudo modificar la configuración del servicio'}), 500


@app.route('/')
@login_required
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/api/status', methods=['GET'])
@login_required
def status():
    return jsonify({
        'status': 'online',
        'mode': 'gunicorn_production',
        'version': '2.24',
        'user': session.get('user', 'admin'),
        'config_dir': CONFIG_DIR,
        'default_conf': DEFAULT_CONF,
        'log_dir': LOG_DIR,
        'log_main': LOG_MAIN,
        'enabled': get_service_enabled()
    })

@app.route('/api/run-stream', methods=['GET'])
@login_required
def run_stream():
    flag = request.args.get('flag', '-t')
    if flag not in VALID_FLAGS:
        return jsonify({'error': 'Bandera no válida'}), 400

    def generate():
        master_fd = None
        slave_fd = None
        process = None
        buffer = ''
        try:
            master_fd, slave_fd = pty.openpty()
            env = dict(os.environ)
            env['TERM'] = 'xterm-256color'
            env['PYTHONUNBUFFERED'] = '1'
            process = subprocess.Popen(
                command_for_flag(flag),
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True
            )
            os.close(slave_fd)
            slave_fd = None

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
                        clean_line = line.replace('\r', '')
                        payload = json.dumps({'type': 'output', 'text': clean_line})
                        yield f'data: {payload}\n\n'
                if process.poll() is not None and not readable:
                    break

            if buffer:
                clean_line = buffer.replace('\r', '')
                if clean_line:
                    payload = json.dumps({'type': 'output', 'text': clean_line})
                    yield f'data: {payload}\n\n'

            if process.poll() is None:
                process.terminate()
            try:
                return_code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                return_code = process.wait()

            end_payload = json.dumps({
                'type': 'end',
                'exit_code': return_code,
                'log_content': read_default_log()
            })
            yield f'data: {end_payload}\n\n'
        except Exception:
            app.logger.exception('Error en la ejecución transmisida')
            err_payload = json.dumps({'type': 'error', 'text': 'Error en ejecución. Revise los logs del servicio.'})
            yield f'data: {err_payload}\n\n'
        finally:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=5)
                except ProcessLookupError:
                    pass
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    response = Response(generate(), mimetype='text/event-stream')
    response.headers['Cache-Control'] = 'no-cache, no-transform'
    response.headers['X-Accel-Buffering'] = 'no'
    response.headers['Connection'] = 'keep-alive'
    return response


@app.route('/api/run', methods=['POST'])
@login_required
def run_command():
    data = request_json()
    if data is None:
        return jsonify({'error': 'JSON no válido'}), 400
    flag = data.get('flag', '-t')
    if not isinstance(flag, str) or flag not in VALID_FLAGS:
        return jsonify({'error': 'Bandera no válida'}), 400

    try:
        env = dict(os.environ)
        env['TERM'] = 'xterm-256color'
        result = subprocess.run(
            command_for_flag(flag),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env
        )
        return jsonify({
            'success': True,
            'exit_code': result.returncode,
            'cmd_output': result.stdout,
            'log_content': read_default_log()
        })
    except Exception:
        app.logger.exception('Error ejecutando comando')
        return jsonify({'error': 'Error ejecutando comando'}), 500


@app.route('/api/logs/list', methods=['GET'])
@login_required
def list_logs():
    candidates = []
    if os.path.exists(LOG_MAIN):
        candidates.append(LOG_MAIN)
    if os.path.isdir(LOG_DIR):
        for root, dirs, filenames in os.walk(LOG_DIR):
            dirs.sort()
            for filename in sorted(filenames):
                candidates.append(os.path.join(root, filename))

    logs = []
    seen = set()
    for candidate in candidates:
        try:
            path = resolve_log_path(candidate)
        except ValueError:
            continue
        if path not in seen and os.path.isfile(path):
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
    try:
        path = resolve_log_path(requested_path)
    except ValueError:
        return jsonify({'error': 'Ruta de log no permitida'}), 403

    if os.path.exists(path):
        if not os.path.isfile(path):
            return jsonify({'error': 'La ruta no es un fichero regular'}), 400
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            return jsonify({'content': content, 'path': path})
        except OSError:
            app.logger.exception('No se pudo leer el log')
            return jsonify({'error': 'No se pudo leer el fichero de log'}), 500
    return jsonify({'content': f'El fichero {path} aún no existe o no se ha generado.', 'path': path})


@app.route('/api/files', methods=['GET'])
@login_required
def list_files():
    files = []
    if os.path.isfile(DEFAULT_CONF):
        files.append({'path': DEFAULT_CONF, 'name': DEFAULT_CONF, 'category': 'config'})

    config_root = os.path.realpath(CONFIG_DIR)
    for path in iter_config_files():
        rel_path = os.path.relpath(path, config_root)
        files.append({'path': path, 'name': path, 'rel': rel_path, 'category': 'list'})

    return jsonify({'files': files})


@app.route('/api/files/read', methods=['POST'])
@login_required
def read_file():
    data = request_json() or {}
    try:
        path = resolve_config_path(data.get('path'), allow_default=True)
    except ValueError:
        return jsonify({'error': 'Ruta de archivo no permitida'}), 403

    if not os.path.exists(path):
        return jsonify({'error': 'Fichero no encontrado'}), 404
    if not os.path.isfile(path):
        return jsonify({'error': 'La ruta no es un fichero regular'}), 400
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        return jsonify({'content': content, 'path': path})
    except OSError:
        app.logger.exception('No se pudo leer el fichero')
        return jsonify({'error': 'No se pudo leer el fichero'}), 500


@app.route('/api/files/save', methods=['POST'])
@login_required
def save_file():
    data = request_json() or {}
    content = data.get('content', '')
    if not isinstance(content, str):
        return jsonify({'error': 'El contenido debe ser texto'}), 400
    try:
        path = resolve_config_path(data.get('path'), allow_default=True)
    except ValueError:
        return jsonify({'error': 'Ruta de archivo no permitida'}), 403

    try:
        if os.path.exists(path) and not os.path.isfile(path):
            return jsonify({'error': 'La ruta no es un fichero regular'}), 400
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        return jsonify({'success': True, 'path': path})
    except OSError:
        app.logger.exception('No se pudo guardar el fichero')
        return jsonify({'error': 'No se pudo guardar el fichero'}), 500


@app.route('/api/files/delete', methods=['POST'])
@login_required
def delete_file():
    data = request_json() or {}
    try:
        path = resolve_config_path(data.get('path'))
    except ValueError:
        return jsonify({'error': 'Ruta de fichero no permitida'}), 403

    config_root = os.path.realpath(CONFIG_DIR)
    rel_path = os.path.relpath(path, config_root)
    filename = os.path.basename(path)
    ext = filename.rsplit('.', 1)[-1] if '.' in filename else ''
    is_numeric_ext = ext.isdigit()
    parent_parts = os.path.dirname(rel_path).split(os.sep)
    is_in_d_dir = any(part.endswith('.d') for part in parent_parts)

    if not (is_in_d_dir or is_numeric_ext):
        return jsonify({'error': 'Solo se permite eliminar ficheros fragmento dentro de directorios .d o ficheros con extensión numérica'}), 403

    try:
        if not os.path.exists(path):
            return jsonify({'error': 'Fichero no encontrado'}), 404
        if not os.path.isfile(path):
            return jsonify({'error': 'La ruta no es un fichero regular'}), 400
        os.remove(path)
        return jsonify({'success': True})
    except OSError:
        app.logger.exception('No se pudo eliminar el fichero')
        return jsonify({'error': 'No se pudo eliminar el fichero'}), 500


@app.route('/api/backup-download', methods=['GET', 'POST'])
@app.route('/api/backup', methods=['GET', 'POST'])
@login_required
def backup_download():
    try:
        memory_file = io.BytesIO()
        config_root = os.path.realpath(CONFIG_DIR)
        with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            for full_path in iter_config_files():
                rel_path = os.path.relpath(full_path, start=config_root)
                zf.write(full_path, os.path.join('pkgsync', rel_path))

        memory_file.seek(0)
        return send_file(
            memory_file,
            mimetype='application/zip',
            as_attachment=True,
            download_name='pkgsync_backup.zip'
        )
    except (OSError, zipfile.BadZipFile):
        app.logger.exception('No se pudo generar la copia de seguridad')
        return jsonify({'error': 'No se pudo generar la copia de seguridad'}), 500


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == '--init':
        if initialize_users():
            print(f'Contraseña inicial guardada en {INITIAL_PASSWORD_FILE}')
        else:
            print('La configuración de usuarios ya existe; no se ha modificado.')
    elif len(sys.argv) != 1:
        print(f'Uso: {sys.argv[0]} [--init]', file=sys.stderr)
        sys.exit(2)
    else:
        print('==================================================')
        print(' PkgSync Web Server v2.24 Gunicorn Edition')
        print(' Modo de desarrollo: flask run o python3 app.py')
        print(' Para producción usa: gunicorn -w 3 -b 0.0.0.0:5000 wsgi:app')
        print('==================================================')
        app.run(
            host=os.environ.get('PKGSYNC_DEV_HOST', '127.0.0.1'),
            port=int(os.environ.get('PKGSYNC_DEV_PORT', '5000')),
            debug=False
        )
