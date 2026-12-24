# pkgsync-manager

Interfaz web local para ejecutar PkgSync, consultar sus registros y editar las listas de `/etc/pkgsync`.

## Instalación en Ubuntu 22.04 o 24.04

El paquete requiere el comando `pkgsync`, que debe estar instalado y disponible en el `PATH` del servicio.

```bash
sudo add-apt-repository ppa:algodelinux/ppa
sudo apt update
sudo apt install pkgsync-manager
sudo pkgsync-manager-set-password
sudo systemctl enable --now pkgsync-manager
```

El comando `pkgsync-manager-set-password` crea el usuario `admin` inicialmente o permite cambiar su contraseña. No se crea ninguna contraseña predeterminada. Para crear otro usuario:

```bash
sudo pkgsync-manager-set-password --username otro-usuario
```

La aplicación escucha en `http://127.0.0.1:5000`. No debe exponerse directamente a la red: para acceso remoto, usar un proxy inverso con TLS y autenticación. El servicio se ejecuta como root porque PkgSync puede instalar y desinstalar paquetes y modificar archivos de `/etc`.

## Configuración

- `/etc/default/pkgsync`: habilitación y rutas principales de PkgSync, gestionadas por el paquete `pkgsync`.
- `/etc/pkgsync/users.json`: hashes de contraseñas, con permisos `0600`.
- `/etc/pkgsync/.secret_key`: clave de sesiones generada aleatoriamente, con permisos `0600`.
- `/var/log/pkgsync/`: registros de PkgSync.

`pkgsync-manager` no incluye una copia de `/etc/default/pkgsync` en su `.deb`. Los archivos de usuarios y la clave de sesión no se pueden leer, modificar, eliminar ni incluir en las copias desde la interfaz web.

La interfaz carga Tailwind CSS, Font Awesome y JSZip desde sus CDN públicos; en un equipo sin acceso a esos servicios, la presentación y las copias simuladas pueden no estar disponibles. Para una red aislada deben servirse copias locales de esos recursos.

## Compilación

En Debian o Ubuntu, instalar las herramientas y dependencias de compilación:

```bash
sudo apt install devscripts debhelper python3-flask
dpkg-buildpackage -us -uc -b
```

Para generar el paquete fuente destinado a un PPA hace falta el tarball original correspondiente en el directorio padre y ejecutar:

```bash
dpkg-buildpackage -S -sa -us -uc
```

## Pruebas

```bash
/usr/bin/python3 -m unittest discover -s tests -v
/usr/bin/python3 -m py_compile app.py wsgi.py pkgsync_appindicator.py pkgsync_manager_set_password.py
```

Las pruebas usan directorios temporales y no modifican la configuración real del sistema.

## Licencia

El código original no incluía un archivo de licencia explícito. Este empaquetado no añade ni cambia la licencia del proyecto.
