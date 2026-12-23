#!/usr/bin/env python3
import argparse
import getpass
import os
import re
import sys

APP_DIR = os.environ.get('PKGSYNC_APP_DIR', '/usr/lib/pkgsync-manager')
sys.path.insert(0, APP_DIR)

import app as pkgsync_app
from werkzeug.security import generate_password_hash


def main():
    parser = argparse.ArgumentParser(description='Crea o actualiza un usuario de PkgSync Manager')
    parser.add_argument('--username', default='admin', help='Nombre del usuario (por defecto: admin)')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', args.username):
        parser.error('El nombre de usuario solo puede contener letras, números, puntos, guiones y guiones bajos')
    password = getpass.getpass('Nueva contraseña: ')
    confirmation = getpass.getpass('Repita la contraseña: ')
    if password != confirmation:
        parser.error('Las contraseñas no coinciden')
    if len(password) < 8:
        parser.error('La contraseña debe tener al menos 8 caracteres')
    with pkgsync_app.exclusive_lock(pkgsync_app.USERS_FILE + '.lock'):
        users = pkgsync_app.load_users()
        users[args.username] = generate_password_hash(password)
        pkgsync_app.save_users(users)
    print(f'Usuario {args.username} guardado en {pkgsync_app.USERS_FILE}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
