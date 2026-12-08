# Comandos Operativos y Estrategia de Pruebas

.. contents::
   :local:

1. El Workspace (Crates)
=========================
- `sw-cli`: Interfaz de línea de comandos.
- `sw-agent`: Daemon principal (IPC, estado, lock).
- `sw-ssh-agent`: Servidor SSH (firma, socket).
- `sw-bitwarden-api`: Cliente HTTP/WS para Bitwarden/Vaultwarden.
- `sw-vault`: Modelos de datos (Ciphers, SyncData).
- `sw-crypto`: Criptografía (AES, RSA, KDF, Memoria bloqueada).
- `sw-config`: Configuración y migración.
- `sw-notify`: Notificaciones D-Bus.
- `sw-systemauth`: Biometría, CallingContext, Sesiones.

2. Comandos de Compilación y Calidad
====================================
Para compilar el binario real para pruebas:
.. code-block:: bash
   cargo install --path crates/sw-cli --force

Para ejecutar los tests del workspace (sin la GUI):
.. code-block:: bash
   cargo test --workspace --exclude sw-gui

Para verificar Linter, Formato y Vulnerabilidades:
.. code-block:: bash
   cargo clippy --workspace --exclude sw-gui --all-targets -- -D warnings
   cargo fmt --all -- --check
   cargo audit

Para medir la cobertura:
.. code-block:: bash
   cargo llvm-cov --workspace --exclude sw-gui --summary-only

3. Smoke Test (Probar de verdad)
================================
El smoke test contra el servidor LOCAL requiere:
1. Levantar Vaultwarden (`docker compose up -d`).
2. Reiniciar el agente (`pkill -9 -f "silverwarden agent"` y `silverwarden agent start &`).
3. Configurar el servidor (`silverwarden config setup` -> Opción 2, `https://localhost`, S).
4. Login (sin 2FA en local).
5. `silverwarden unlock` y `silverwarden sync` (debe dar 8 elementos).
6. Probar CRUD (`silverwarden logins create`, `list`, `delete`).
   Nota: el comando correcto es `silverwarden logins delete "Nombre"` (sin `--name`).
7. Probar SSH (`SSH_AUTH_SOCK=~/.silverwarden-ssh-agent.sock ssh-add -L` -> 2 claves).

El smoke test contra DISROOT requiere:
1. Configurar servidor (`https://vault.disroot.org`, certs N).
2. Login (pedirá 2FA, elegir 0 para TOTP).
3. Sync (debe dar 278 elementos).
4. `ssh-add -L` (debe mostrar 3 claves reales).

4. Solución de Problemas Comunes (Troubleshooting)
==================================================
- **Error `ChaCha20Poly1305 decryption failed`:** El CLI guardó el token con un PIN y luego el agente tiene otro PIN. Solución: Hacer `login` de nuevo con el agente corriendo y el PIN ya configurado.
- **Error `Invalid TOTP code`:** El reloj del PC está desincronizado. Solución: `sudo timedatectl set-ntp true`.
- **El SSH Agent no ve las claves:** Asegurarse de que el sync trajo las claves (en Disroot vienen como Notas Seguras).
- **Docker se queda colgado:** No matar los contenedores si se están revisando logs (`docker logs`).