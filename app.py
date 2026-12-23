#!/usr/bin/env python3
"""
PkgSync Web App v2.21 Gunicorn Edition - Servidor Backend Flask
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
from functools import wraps
from flask import Flask, request, jsonify, send_file, send_from_directory, Response, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder='.', static_url_path='')

# Clave secreta fija para mantener cookies válidas tras reiniciar systemd/gunicorn
app.secret_key = "clave_secreta_super_segura_pkgsync_web_gui_v221"

CONFIG_DIR = "/etc/pkgsync"
DEFAULT_CONF = "/etc/default/pkgsync"
LOG_DIR = "/var/log/pkgsync"
LOG_MAIN = "/var/log/pkgsync.log"
USERS_FILE = "/etc/pkgsync/users.json"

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
    """Carga los usuarios desde /etc/pkgsync/users.json o crea el fichero por defecto."""
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    
    default_users = {
        "admin": generate_password_hash("pkgsync")
    }
    save_users(default_users)
    return default_users

def save_users(users_dict):
    """Guarda el diccionario de usuarios en /etc/pkgsync/users.json con permisos estrictos."""
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(USERS_FILE, 'w', encoding='utf-8') as f:
            json.dump(users_dict, f, indent=2)
        os.chmod(USERS_FILE, 0o600)
    except Exception as e:
        print(f"Error guardando usuarios en {USERS_FILE}: {e}")

load_users()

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
        if username in users and check_password_hash(users[username], password):
            session['logged_in'] = True
            session['user'] = username
            return redirect(url_for('index'))
        else:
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
    data = request.json or {}
    current_password = data.get('current_password', '').strip()
    new_password = data.get('new_password', '').strip()

    if not current_password or not new_password:
        return jsonify({'error': 'Todos los campos son obligatorios'}), 400

    username = session.get('user')
    users = load_users()

    if username not in users or not check_password_hash(users[username], current_password):
        return jsonify({'error': 'La contraseña actual es incorrecta'}), 400

    if len(new_password) < 4:
        return jsonify({'error': 'La nueva contraseña debe tener al menos 4 caracteres'}), 400

    users[username] = generate_password_hash(new_password)
    save_users(users)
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
    data = request.json or {}
    enable = data.get('enabled', True)
    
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
    except Exception as e:
        return jsonify({'error': f'No se pudo modificar {DEFAULT_CONF}: {str(e)}'}), 500

@app.route('/')
@login_required
def index():
    return send_from_directory('.', 'index.html')

@app.route('/api/status', methods=['GET'])
@login_required
def status():
    return jsonify({
        'status': 'online',
        'mode': 'gunicorn_production',
        'version': '2.21_gunicorn',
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
    
    valid_flags = ['', 'none', 'sync', '-tmusthave', '-tmayhave', '-tmaynothave', '-t', '-s', '-sn', '-tr']
    if flag not in valid_flags:
        return jsonify({'error': 'Bandera no válida'}), 400

    def generate():
        master_fd, slave_fd = pty.openpty()
        cmd = ['pkgsync']
        if flag and flag not in ['', 'none', 'sync']:
            cmd.append(flag)

        env = dict(os.environ)
        env['TERM'] = 'xterm-256color'
        env['PYTHONUNBUFFERED'] = '1'

        try:
            process = subprocess.Popen(
                cmd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True
            )
            os.close(slave_fd)

            buffer = ""
            while True:
                r, _, _ = select.select([master_fd], [], [], 0.05)
                if master_fd in r:
                    try:
                        data = os.read(master_fd, 1024)
                        if not data:
                            break
                        text = data.decode('utf-8', errors='replace')
                        buffer += text

                        while '\n' in buffer:
                            line, buffer = buffer.split('\n', 1)
                            clean_line = line.replace('\r', '')
                            payload = json.dumps({'type': 'output', 'text': clean_line})
                            yield f"data: {payload}\n\n"

                    except OSError:
                        break
                else:
                    if buffer:
                        clean_line = buffer.replace('\r', '')
                        payload = json.dumps({'type': 'output', 'text': clean_line})
                        yield f"data: {payload}\n\n"
                        buffer = ""

                if process.poll() is not None and not r:
                    break

            if buffer:
                clean_line = buffer.replace('\r', '')
                if clean_line:
                    payload = json.dumps({'type': 'output', 'text': clean_line})
                    yield f"data: {payload}\n\n"

            os.close(master_fd)
            return_code = process.wait()

            log_content = ""
            default_log_file = os.path.join(LOG_DIR, "removefromlists.log")
            if os.path.exists(default_log_file):
                try:
                    with open(default_log_file, 'r', encoding='utf-8', errors='ignore') as f:
                        log_content = f.read()
                except Exception:
                    log_content = "No se pudo leer el fichero de log."

            end_payload = json.dumps({
                'type': 'end',
                'exit_code': return_code,
                'log_content': log_content
            })
            yield f"data: {end_payload}\n\n"

        except Exception as e:
            try:
                os.close(master_fd)
            except Exception:
                pass
            err_payload = json.dumps({'type': 'error', 'text': f"Error en ejecución: {str(e)}"})
            yield f"data: {err_payload}\n\n"

    response = Response(generate(), mimetype='text/event-stream')
    response.headers['Cache-Control'] = 'no-cache, no-transform'
    response.headers['X-Accel-Buffering'] = 'no'
    response.headers['Connection'] = 'keep-alive'
    return response

@app.route('/api/run', methods=['POST'])
@login_required
def run_command():
    data = request.json or {}
    flag = data.get('flag', '-t')
    
    valid_flags = ['', 'none', 'sync', '-tmusthave', '-tmayhave', '-tmaynothave', '-t', '-s', '-sn', '-tr']
    if flag not in valid_flags:
        return jsonify({'error': 'Bandera no válida'}), 400

    try:
        env = dict(os.environ)
        env['TERM'] = 'xterm-256color'
        cmd = ['pkgsync']
        if flag and flag not in ['', 'none', 'sync']:
            cmd.append(flag)

        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        output = result.stdout

        log_content = ""
        default_log_file = os.path.join(LOG_DIR, "removefromlists.log")
        if os.path.exists(default_log_file):
            try:
                with open(default_log_file, 'r', encoding='utf-8', errors='ignore') as f:
                    log_content = f.read()
            except Exception:
                log_content = "No se pudo leer el fichero de log."

        return jsonify({
            'success': True,
            'exit_code': result.returncode,
            'cmd_output': output,
            'log_content': log_content
        })
    except Exception as e:
        return jsonify({'error': f'Error ejecutando pkgsync: {str(e)}'}), 500

@app.route('/api/logs/list', methods=['GET'])
@login_required
def list_logs():
    logs = []
    
    if os.path.exists(LOG_MAIN):
        logs.append({'path': LOG_MAIN, 'name': LOG_MAIN})

    if os.path.exists(LOG_DIR):
        for root, dirs, filenames in os.walk(LOG_DIR):
            for fname in sorted(filenames):
                full_path = os.path.join(root, fname)
                logs.append({'path': full_path, 'name': full_path})

    if not logs:
        logs = [
            {'path': os.path.join(LOG_DIR, "removefromlists.log"), 'name': "/var/log/pkgsync/removefromlists.log"},
            {'path': LOG_MAIN, 'name': LOG_MAIN}
        ]

    return jsonify({'logs': logs})

@app.route('/api/log', methods=['GET'])
@login_required
def get_log():
    path = request.args.get('path', os.path.join(LOG_DIR, "removefromlists.log"))
    
    if not (path == LOG_MAIN or path.startswith(LOG_DIR)):
        return jsonify({'error': 'Ruta de log no permitida', 'path': path}), 403

    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            return jsonify({'content': content, 'path': path})
        except Exception as e:
            return jsonify({'error': str(e), 'path': path}), 500
    return jsonify({'content': f'El fichero {path} aún no existe o no se ha generado.', 'path': path})

@app.route('/api/files', methods=['GET'])
@login_required
def list_files():
    files = []
    if os.path.exists(DEFAULT_CONF):
        files.append({'path': DEFAULT_CONF, 'name': '/etc/default/pkgsync', 'category': 'config'})

    if os.path.exists(CONFIG_DIR):
        for root, dirs, filenames in os.walk(CONFIG_DIR):
            for fname in sorted(filenames):
                if fname.endswith('.all') or fname == 'users.json':
                    continue
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, CONFIG_DIR)
                files.append({'path': full_path, 'name': full_path, 'rel': rel_path, 'category': 'list'})

    return jsonify({'files': files})

@app.route('/api/files/read', methods=['POST'])
@login_required
def read_file():
    path = request.json.get('path')
    if not path or not os.path.exists(path) or path.endswith('users.json'):
        return jsonify({'error': 'Fichero no encontrado o protegido'}), 404
    
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        return jsonify({'content': content, 'path': path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/files/save', methods=['POST'])
@login_required
def save_file():
    path = request.json.get('path')
    content = request.json.get('content', '')

    if not path or not (path.startswith(CONFIG_DIR) or path == DEFAULT_CONF) or path.endswith('users.json'):
        return jsonify({'error': 'Ruta de archivo no permitida'}), 403

    if path.endswith('.all'):
        return jsonify({'error': 'No se permite guardar ficheros con extensión .all'}), 403

    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        return jsonify({'success': True, 'path': path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/files/delete', methods=['POST'])
@login_required
def delete_file():
    path = request.json.get('path')
    if not path or not path.startswith(CONFIG_DIR) or path.endswith('users.json'):
        return jsonify({'error': 'Ruta de fichero no permitida'}), 403

    filename = os.path.basename(path)
    ext = filename.rsplit('.', 1)[-1] if '.' in filename else ''
    is_numeric_ext = ext.isdigit()
    is_in_d_dir = '.d/' in path

    if not (is_in_d_dir or is_numeric_ext):
        return jsonify({'error': 'Solo se permite eliminar ficheros fragmento dentro de directorios .d o ficheros con extensión numérica'}), 403

    try:
        if os.path.exists(path):
            os.remove(path)
            return jsonify({'success': True})
        return jsonify({'error': 'Fichero no encontrado'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/backup-download', methods=['GET', 'POST'])
@app.route('/api/backup', methods=['GET', 'POST'])
@login_required
def backup_download():
    try:
        memory_file = io.BytesIO()
        with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            if os.path.exists(CONFIG_DIR):
                for root, dirs, files in os.walk(CONFIG_DIR):
                    for file in files:
                        if file.endswith('.all') or file == 'users.json':
                            continue
                        full_path = os.path.join(root, file)
                        rel_path = os.path.relpath(full_path, start=CONFIG_DIR)
                        arcname = os.path.join('pkgsync', rel_path)
                        zf.write(full_path, arcname)

        memory_file.seek(0)
        return send_file(
            memory_file,
            mimetype='application/zip',
            as_attachment=True,
            download_name='pkgsync_backup.zip'
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("==================================================")
    print(" PkgSync Web Server v2.21 Gunicorn Edition")
    print(" Modo de desarrollo: flask run o python3 app.py")
    print(" Para producción usa: gunicorn -w 3 -b 0.0.0.0:5000 wsgi:app")
    print("==================================================")
    app.run(host='0.0.0.0', port=5000, debug=False)
