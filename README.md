# pkgsync-manager

Interfaz web para administrar las listas y ejecuciones de `pkgsync`. La versión 2.24 conserva las acciones y la interfaz de la versión 2.23 publicada en el PPA y corrige vulnerabilidades de autenticación y acceso a ficheros.

## Instalación en Ubuntu 22.04 o 24.04

```bash
sudo add-apt-repository ppa:algodelinux/ppa
sudo apt update
sudo apt install pkgsync-manager
```

El paquete instala la interfaz en `/usr/share/pkgsync-manager` y un servicio systemd llamado `pkgsync-manager`. No duplica los ficheros propiedad del paquete `pkgsync`, incluidos `/etc/default/pkgsync`, `/usr/sbin/pkgsync`, `musthave-minimize` y el indicador de escritorio.

## Primer acceso

1. Abre `https://SERVIDOR:5000`.
2. Usa el usuario `admin` y la contraseña aleatoria guardada durante la instalación:

   ```bash
   sudo cat /etc/pkgsync/initial-password
   ```

3. Cambia la contraseña desde la interfaz. La nueva debe tener al menos 12 caracteres y el fichero de contraseña inicial se elimina después del cambio.

Las instalaciones que conservaban la contraseña histórica por defecto la migran automáticamente a una contraseña aleatoria. Los demás usuarios y contraseñas no se modifican. El PDF de la versión 2.23 se conserva como documento histórico; su sección de credenciales por defecto ya no aplica.

## HTTPS y configuración

El `postinst` genera un certificado autofirmado solo cuando no existe uno previo. Para usar un certificado de confianza, sustituye estos ficheros y reinicia el servicio:

```text
/etc/ssl/certs/pkgsync-manager-selfsigned.crt
/etc/ssl/private/pkgsync-manager-selfsigned.key
```

```bash
sudo systemctl restart pkgsync-manager
```

En noble se exige `gunicorn (>= 20.1.0-6ubuntu0.1)`, que corrige el uso de `ssl.wrap_socket` eliminado en Python 3.12. El constructor usa esa dependencia para noble y la versión compatible del sistema para jammy.

Revisa `ENABLE` en `/etc/default/pkgsync`. La interfaz deshabilita las ejecuciones si el fichero falta, no se puede leer o no contiene un valor válido.

## Compilar jammy y noble

Instala las herramientas de compilación:

```bash
sudo apt install dpkg-dev debhelper python3-flask lintian
```

Genera los paquetes fuente y binarios sin firmar en un directorio externo al repositorio:

```bash
tools/build-packages.sh /tmp/pkgsync-manager-packages
```

El script ejecuta las pruebas durante cada compilación y produce versiones `2.24~jammy1` y `2.24~noble1`. Para publicar en Launchpad hay que firmar los ficheros `.changes` con la clave del mantenedor y subirlos con `dput`.

## Pruebas

```bash
/usr/bin/python3 -m unittest discover -s tests -v
```

Las pruebas utilizan directorios temporales y comandos ficticios; no modifican la configuración real ni ejecutan `pkgsync`.
