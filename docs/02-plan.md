# 02 — Plan (Fase 2 — Planificación y arquitectura)

**Proyecto:** silverWarden-rs — Reescritura de Goldwarden en Rust + Tauri
**Fecha:** 2026-10-24 · **Última actualización:** 2026-12-08
**Estado:** 🟢 M1–M6 cerrados; M7 ~90 % (solo SW-066 bloquea el MVP); plan de cierre integrado en §10
**Rol de la IA:** Project Manager / Arquitecto
**Basado en:** `docs/01-analisis.md` + inspección directa del código fuente de goldwarden (github.com/quexten/goldwarden).
**Licencia:** GPL-3.0

---

## Mapa de documentos (fuente única)

| Documento | Rol | Cuándo se usa |
| --- | --- | --- |
| `docs/02-plan.md` | **Plan maestro**: arquitectura, alcance, milestones, plan de cierre integrado (§10) | Punto de entrada para entender el proyecto |
| `docs/backlog.md` | **Detalle humano de HUs** y reglas de cierre | Al planear o revisar una HU |
| `docs/backlog.yaml` | **Cola ejecutable en formato IA**: orden, dependencias, archivos, pasos, verificación y DoD | Lo consume el agente develop para implementar |
| `docs/hu/SW-*.md` | Spec de implementación cuando una HU lo requiere | Antes de tocar código de esa HU |
| `docs/03-ejecucion.md` | Evidencia real de ejecución (comandos + salida) | Al cerrar una HU |
| `docs/04-validacion.md` | Validación por milestone y gates | Al cerrar un milestone |
| `docs/deuda-tecnica.md` | Fichas de deuda y su disposición | Al revisar riesgos |
| `docs/adr/` | Decisiones arquitectónicas | Antes de cambiar un contrato |
| `docs/05-plan-cierre.md` | **Anexo histórico** del plan de cierre (detalle de las 100 tareas) | Solo para trazabilidad; el estado vivo está en §10 |

> Regla de centralización: si un dato contradice a otro documento, manda este plan para alcance/estado y `docs/backlog.yaml` para la cola de ejecución. Los documentos de anexo no se actualizan salvo para corregir una errata.

---

## 0. Decisiones de alcance confirmadas

| Tema | Decisión |
| --- | --- |
| Estrategia | **MVP primero, luego crecer sobre él** |
| MVP | **M1 → M2 → M3 → M4 → M5** (cripto → migración → agente → vault/API → SSH agent), **con CLI + GUI Tauri como clientes del agente** |
| Post-MVP | Autotipo, TOTP UI, browser biometrics, Windows, empaquetado |
| GUI | **No es "post-MVP"**. Es parte del MVP, como cliente IPC del agente (M7 se adelanta) |
| M4 | **✅ Completado.** Vault + API Bitwarden (SW-030 a SW-036). FIDO2 se pospone |
| D47 — Configuración guiada | **`silverwarden config setup`**. El CLI pregunta explícitamente si el servidor es Bitwarden Oficial, Vaultwarden o Manual, y si se debe aceptar el certificado autofirmado (`danger_accept_invalid_certs`). |
| Arquitectura | **GUI = cliente IPC del agente**. Agente obligatorio |
| Migración | Incluye config, vault, PIN y **claves SSH importadas** |
| Coexistencia Go/Rust | **Importar una vez y seguir** (no bidireccional en caliente) |
| Calidad estática | **Clippy** (Sonar descartado) |
| Cobertura | **≥85% líneas global núcleo; ≥90% en `sw-crypto`** |
| Repo | Rama en repo Go local → migración a repo propio en M10 |
| Licencia | GPL-3.0 |

---

## 1. Solución propuesta y arquitectura de alto nivel

Workspace de crates Rust con un núcleo multiplataforma y binarios delgados, más una GUI Tauri:
```text
silverwarden-rs/ (rama en repo Go local; luego repo propio)
├── Cargo.toml                  # workspace
├── LICENSE                     # GPL-3.0
├── crates/
│   ├── sw-crypto/              # M1 — KDF, claves, EncString, AES, RSA, memoria bloqueada
│   ├── sw-config/              # M2 — goldwarden.json, cifrado de config, migración Go
│   ├── sw-vault/               # M4 — modelos SyncData/Cipher, stores en memoria
│   ├── sw-ipc/                 # M3 — protocolo IPC propio (post-import)
│   ├── sw-agent/               # M3 — daemon: estado, actions, sesiones, sockets
│   ├── sw-bitwarden-api/       # M4 — REST + websocket + auth + sync
│   ├── sw-ssh-agent/           # M5 — servidor ssh-agent
│   ├── sw-systemauth/          # M3/M6 — sesiones, pinentry, biometría (abstracción por SO)
│   ├── sw-autotype/            # M8 — X11 (x11rb) / libportal [post-MVP]
│   ├── sw-notify/              # M6 — notificaciones (portal/dbus) [post-MVP]
│   ├── sw-browserbiometrics/   # M9 — native-messaging bridge [post-MVP]
│   ├── sw-cli/                 # binario silverwarden (CLI contra el agente)
│   └── sw-gui/                 # M7 — app Tauri (src-tauri + Svelte 5 + TS)
└── .github/workflows/          # CI: tests, clippy, audit, matrix 3 SO
```

**Principio rector:** el núcleo (crypto→config→ipc→agent→vault→api→ssh) es código de librería sin GUI, testeable y publicable en crates.io. Tauri es un cliente más del agente, al mismo nivel que la CLI.

---

## 2. Componentes, límites y flujo de datos

**Flujo principal (MVP):**
```text
┌─────────────┐       ┌─────────────┐       ┌─────────────┐
│     CLI     │────▶  │   Agente    │  ◀────│     GUI     │
│  (sw-cli)   │  IPC  │ (sw-agent)  │  IPC  │  (sw-gui)   │
└─────────────┘       └─────────────┘       └─────────────┘
                             │
                             ▼
                      ┌─────────────┐
                      │    Vault    │
                      │ (sw-vault)  │
                      └─────────────┘
```

**Regla:** El agente es el único dueño del estado (vault, `user_symmetric_key`, sesiones). La GUI y el CLI son clientes que hablan el mismo protocolo IPC.

Nota sobre sockets:
- Socket del agente: `~/.silverwarden.sock` con permisos `0600`.
- Si `~/.goldwarden.sock` está activo, la CLI muestra advertencia al usuario (D37).
- El SSH agent es un segundo socket servido por `sw-ssh-agent` contra el mismo vault.

**Compatibilidad verificada en inspección (formatos que M2/M4 deben replicar):**

| Formato | Evidencia en código Go | Requisito Rust |
| --- | --- | --- |
| Config `~/.config/goldwarden/goldwarden.json` (0600) | `config.go` | serde JSON idéntico (13 campos PascalCase); campos cifrados = **Tink ChaCha20-Poly1305** (header 5B + nonce 12B + ct + tag 16B) base64; clave = **Argon2i** (no id, t=2, m=2048, p=8, salt=DeviceUUID_bytes); `ConfigKeyHash` = **hex(SHA3-256(key))** |
| Migración de path viejo `~/.config/goldwarden.json` | `ReadConfig` | Replicar corrigiendo bug de Go (devolver `Ok` si el rename tiene éxito); directorio 0700, archivo 0600 |
| Caché de vault `SyncData` JSON en disco | `sync.go` WriteVault/ReadVault | **Implementado en SW-032.** Ruta: `~/.local/share/silverwarden/vault.json` (0600) vía `dirs::data_dir()` (multiplataforma). `last_synced` en memoria y metadatos |
| Claves SSH importadas | vault notes `custom-type: ssh-key` + ciphers SSHKey | Se descargan y sincronizan en M5 (SSH agent), no en M2. La migración local solo toca config |
| Sesiones `AccessVault` / `SSHKey` / `Pin`, TTL 60 min | `systemauth.go` | **Implementado en SW-023 (D36). Endurecido respecto a Go:** `AccessVault` y `Pin` con match exacto de 3 PIDs (PID, PPID, Grand-PPID) y expiración inmediata si el PID muere; `SSHKey` solo permite match laxo por tipo si el solicitante es cliente SSH/Git (`ssh`, `ssh-keygen`, `git`) |
| EncString `tipo.iv|ct|mac` base64, tipos 0/1/2; AES-CBC-256+HMAC-SHA256; RSA-OAEP-**SHA1** legacy | `encstring.go` | **Implementado en SW-002 y SW-031.** Paridad estricta; tipos 0 y 2 soportados para decrypt (como Go) |
| SSH agent: List/Sign/SignWithFlags; flags rsa-sha2-256/512; detección `SSHSIG` git | `ssh.go` | Semántica idéntica, aprobación por pinentry + sesión |

**Protocolo IPC (cambio respecto al borrador anterior):** al elegir "importar una vez y seguir", **no** se replica el envelope Go con tabla FNV-1a-64. Se define un protocolo propio en `sw-ipc` (JSON limpio `IpcMessage` + framing `u32` big-endian, buffer máx 4MB). El socket de silverWarden corre en `~/.silverwarden.sock` (0600). Para prevenir conflictos si Goldwarden Go sigue en segundo plano, la CLI detecta si `~/.goldwarden.sock` está activo y muestra una advertencia al usuario.

---

## 3. Decisiones técnicas y justificación

| # | Decisión | Alternativas | Justificación |
| --- | --- | --- | --- |
| D-1 | **RustCrypto** (`aes`, `cbc`, `hmac`, `sha2`, `sha3`, `hkdf`, `argon2`, `rsa`, `chacha20poly1305`) | `ring`, `sodiumoxide` | Única opción con cobertura exacta: AES-CBC+PKCS7, RSA-OAEP-SHA1 (legacy Bitwarden), ChaCha20-Poly1305 (config), argon2 con parámetros exactos, SHA3-256 |
| D-2 | **LockedBuffer propio** (trait `LockedBuffer`: `MemLockedBuffer` con mlock+MADV_DONTDUMP vía `rustix`, `MemoryBuffer` sin mlock) + `zeroize` | Crate `secrets`, `memsec` | Paridad con el flag `useMemguard` de Go; control total del wipe; testeable |
| D-3 | **tokio** | async-std, smol | Ecosistema: tungstenite, reqwest, Tauri, zbus async |
| D-4 | **russh para SSH Agent** (`russh::keys::agent::server`) con `ssh-key` para criptografía y parseo | Protocolo directo manual | Ecosistema probado y asíncrono; provee trait `Agent` con hooks estándar (`confirm_request`), gestión de conexiones y serialización OpenSSH, reduciendo bugs en el parser de wire format |
| D-5 | **Importación única + IPC propio** (revisada) | Compatibilidad bidireccional con envelope Go | Decisión del usuario: importar una vez y seguir. Elimina tabla FNV y riesgo de interop frágil. La compatibilidad se limita a **formatos on-disk** (config, vault, claves SSH) |
| D-6 | **Tauri v2 + Svelte 5 + TS** (parte del MVP) | Electron, GTK-rs | Tauri da empaquetado multiplataforma (msi/dmg) gratis |
| D-7 | **zbus** (D-Bus puro Rust) | `dbus` crate (libdbus C) | Sin dependencia C; polkit y notificaciones por portal |
| D-8 | **reqwest + tokio-tungstenite** | ureq, actix | Estándar de facto; TLS nativo |
| D-9 | **Serialización msgpack**: `rmp-serde` | — | Paridad con notificaciones websocket Bitwarden |
| D-10 | FIDO2 vía `fido2`/`ctap-hid-fido2` en M4, aislado detrás de trait | Solo TOTP | FIDO2 es el 2FA más riesgoso; el trait permite degradar a TOTP/email sin tocar el flujo de login |
| D30 | **KDF del config usa Argon2i (no id)**: $t=2, m=2048\text{ (2 GiB)}, p=8$ con salt = bytes de `DeviceUUID` | Argon2id, PBKDF2 | Paridad estricta con la derivación de clave de PIN en Goldwarden Go (`argon2.Key` variante `i`) |
| D31 | **Cifrado ChaCha20-Poly1305 con formato Tink exacto**: cabecera 5 bytes (0x00 + key ID 4B) + nonce 12B + CT + tag 16B | ChaCha20-Poly1305 plano | Goldwarden Go utiliza Google Tink. Los campos cifrados en `goldwarden.json` son strings base64 que envuelven este wire format binario de Tink |
| D32 | **ConfigKeyHash = hex(SHA3-256(key_derivado))** | SHA-256, bcrypt | Paridad exacta con Go para validar PIN; comparación segura en tiempo constante con `subtle::ConstantTimeEq` |
| D33 | **Escritura atómica de archivos (tempfile + rename)** | Sobrescritura directa | Previene corrupción o pérdida total de datos por interrupción abrupta observada en la implementación de Go |
| D34 | **Migración de ruta legacy devuelve Ok en éxito** | Replicar bug de Go | Go retornaba error tras un rename exitoso al buscar el archivo viejo inexistente; Rust retorna `Ok(())` si el movimiento es limpio |
| D35 | **SW-013 migra estado local; descarga de Vault/SSH en M4** | Descarga remota en M2 | El archivo en disco solo contiene configuración; la sincronización y descarga de ciphers/claves SSH se realiza en M4 vía `silverwarden sync` |
| D36 | **Endurecimiento de sesiones (D-IPC-3 mejorado)** | Semántica laxa de Go | Para `AccessVault` y `Pin`: coincidencia estricta de PID, PPID y Grand-PPID con expiración si el PID muere. Para `SSHKey`: coincidencia de tipo solo para clientes SSH/Git (`ssh`, `ssh-keygen`, `git`), exigiendo coincidencia completa de 3 PIDs para otros ejecutables |
| D37 | **Aislamiento de socket y advertencia de Go activo** | Reusar socket Go | Socket propio en `~/.silverwarden.sock` (0600) con limpieza de huérfanos. Si `~/.goldwarden.sock` está activo, la CLI muestra advertencia de recomendación de detención para evitar colisiones |
| D38 | **Headers HTTP y formato de cliente Bitwarden** | Headers genéricos | Inclusión estricta de `User-Agent: silverwarden/0.0.1`, `Device-Type: 10`, `Bitwarden-Client-Name: silverwarden`, `Bitwarden-Client-Version: 0.0.1` y `Auth-Email: base64(email)` en cuerpos form-urlencoded |
| D39 | **Caché atómico de Vault en `~/.local/share/silverwarden/vault.json` (0600)** | Sin caché o texto claro | Persistencia atómica (tempfile + rename) del JSON `SyncData` íntegro con permisos 0600 vía `dirs::data_dir()`; ciphers cargados en memoria como `EncString` (cifrados) para descifrado bajo demanda |
| D40 | **2FA progresivo (TOTP/Email primero, FIDO2 diferido)** | FIDO2 obligatorio en MVP | TOTP y email se integran en el flujo de login; FIDO2 queda desacoplado para versión posterior por complejidad y estabilidad de drivers HID |
| D41 | **Orden de dependencias de M4** | Implementación ad-hoc | SW-030 (HTTP) → SW-031 (Modelos) → SW-033 (Login) → SW-032 (Sync) → SW-036 (CRUD) → SW-035 (Websocket) → SW-034 (2FA) |
| D42 | **GUI como cliente IPC** | GUI con acceso directo a vault/servidor | La GUI Tauri (`sw-gui`) es un cliente IPC del agente, igual que el CLI. No accede al vault ni al servidor directamente. El agente expone acciones IPC nuevas para la GUI: `GetLogins`, `DecryptCipher`, `SearchLogins`, `ListSSHKeys`, `ImportSSHKey` |
| D43 | **Agente obligatorio** | GUI autocontenida | La GUI no funciona si el agente no está corriendo. Muestra un mensaje claro: "Ejecuta `silverwarden agent start`" |
| D44 | **Descifrado bajo demanda** | Descifrado masivo en memoria | El vault se guarda cifrado en disco (SW-032). En memoria, los ciphers se mantienen como `EncString` (cifrados). Se descifran solo cuando el usuario (o el agente SSH) los pide. La `user_symmetric_key` nunca se guarda en el `VaultStore`; se pasa como argumento a las funciones que descifran |
| D45 | **Vista SSH Keys en la GUI** | Claves SSH solo por CLI | La GUI tiene una vista específica para claves SSH (M7.5). Permite listar, importar y ver la clave pública. Nunca muestra la clave privada |
| D46 | **Gestor y ciclo de vida de claves SSH (M5)** | Manejo local en memoria | Las claves SSH se almacenan como Cipher tipo 2 (Secure Note) con campos personalizados (`ssh-key`, `public-key`, `private-key`). En reposo residen cifradas; el agente SSH solo descifra la clave privada en memoria bloqueada durante la firma (`sign_request`). Las operaciones `add_identity`/`remove_identity` y las acciones IPC de GUI (`ImportSSHKey`, `NewSSHKey`, `DeleteSSHKey`, `ListSSHKeys`) sincronizan contra el servidor Bitwarden (`POST`/`DELETE /ciphers`). |
| D47 | **Configuración guiada (`silverwarden config setup`)** | Configuración manual de URLs | El CLI guía interactivamente al usuario preguntando si el servidor es Bitwarden Oficial, Vaultwarden o Manual, configurando endpoints (`/identity`, `/api`, `/notifications`) y si debe aceptar certificados autofirmados (`danger_accept_invalid_certs`). |
| D48 | **Campo `encryptedFor` en POST /ciphers** | Omitir `encryptedFor` | Vaultwarden 1.37.4+ requiere que el POST /ciphers incluya el UUID del perfil (`encryptedFor`) para evitar el error 422 Unprocessable Entity. Implementado en el cliente Rust (`sw-vault` y `sw-agent`). |

---

## 4. Estrategia de pruebas y aseguramiento de calidad

**Controles obligatorios (confirmados):**

| Control | Herramienta | Umbral | Desde |
| --- | --- | --- | --- |
| Tests unitarios + integración | `cargo test` | **100% pasan; 0 ignorados sin justificación** | M1 |
| Cobertura | `cargo-llvm-cov` | **≥85% líneas global núcleo; ≥90% en `sw-crypto`** | M1 |
| Linter / calidad estática | **`clippy -D warnings`** | **0 warnings** | M1 |
| Formato | `rustfmt --check` | 0 diffs | M1 |
| Vulnerabilidades deps | `cargo audit` | 0 advisories críticos/altos sin excepción aprobada | M1 |
| Licencias/deps | `cargo deny` | GPL-3.0 compatible | M2 |
| SAST | `semgrep` (reglas Rust) | **0 hallazgos critical/high** | M3 |
| Fuzzing cripto | `cargo-fuzz` | corpus en repo, 5 min en CI main | M1 |
| Interop de formatos | fixtures reales del repo Go | config/vault/claves leídos correctamente | M2, M4 |
| End-to-end | vault.disroot.org | login+sync+ssh-add+git sign | M4, M5 |

**Notas:**
- **Sonar descartado.** Clippy cubre el análisis estático de Rust mejor que Sonar (que no tiene analizador nativo de Rust). No se incluye servicio externo ni dashboard.
- La cobertura del 85%/90% aplica al **núcleo** (crates de librería). La **GUI Tauri** se valida con E2E (no con cobertura de Rust, porque es frontend web); se puede usar `tauri-driver` o `playwright` para tests E2E.
- El **agente** cuenta con tests de integración con el CLI real (verificado en SW-025 y SW-030).
- Los umbrales son acordados con el usuario, no valores universales.

---

## 5. Estrategia de entrega, despliegue y reversión

- **Milestones del proyecto:**
  - **M1–M3:** ✅ **Completados.** (Criptografía, config/migración y agente/IPC/CLI).
  - **M4:** ✅ **Completado.** (SW-030 a SW-036 cerradas y validadas; FIDO2 pospuesto).
  - **M5:** ✅ **Completado.** (SSH agent con `russh`: SW-040 a SW-046 cerradas y validadas; interop real con OpenSSH y Git).
  - **M7 (GUI):** 🟡 **En curso (~90 %).** **Se adelanta** para que la GUI esté disponible cuanto antes (no es post-MVP). Hechas SW-060…SW-063 y SW-065 (login gráfico + 2FA); parcial SW-064. Orden restante: aprobación SSH gráfica (SW-066) → E2E (SW-069) → biometría (SW-067) y MD5/rename SSH (SW-068).
  - **M6:** ✅ **Completado.**
  - **M8–M10:** Post-MVP (HUs detalladas en `docs/backlog.md`).
- **Repo:** rama `silverwarden-rs` en el repo Go local; se migra a repo propio en M10.
- **Versionado:** semver por milestone; tags `v0.x.0-mN`.
- **Entrega:** cada milestone = conjunto de tareas del backlog aceptadas + evidencia de controles.
- **Empaquetado (M10, post-MVP):** crates.io (libs núcleo), Flatpak (Linux), .msi (Windows), .dmg (macOS), vía CI.
- **Migración y reversión:** `silverwarden migrate` hace **backup automático** (`goldwarden.json.bak-<timestamp>`) antes de tocar nada, importa la configuración local a la nueva ruta y verifica el desbloqueo con el PIN. Dado que las claves SSH y ciphers del vault no residen en texto claro en disco (o no deben presumirse locales), la migración local concluye guiando al usuario a ejecutar `silverwarden sync` (M4) para descargar y descifrar el vault completo. Rollback: detener silverWarden-rs, restaurar backup, arrancar Goldwarden Go.
- **Roll-forward:** si la migración falla a mitad, no se destruye nada sin backup verificado.
- **No hay coexistencia en caliente:** una vez migrado, el agente Go no se usa. El importador es de un solo sentido.
- **Lecciones aprendidas:** En M10 se documentarán las lecciones aprendidas y los patrones de seguridad aplicados (ver `docs/lecciones-aprendidas.md`). Este documento servirá como base para la v2 (si se hace) y para futuros proyectos.

---

## 6. Riesgos y mitigaciones

| Riesgo | Impacto | Mitigación |
| --- | --- | --- |
| Paridad criptográfica (encstring tipos legacy, RSA-OAEP-SHA1) | Alto | ✅ **Mitigado.** Verificado byte a byte en KDF, stretch, cipher, RSA y login |
| Ritmo 1h/día | Alto | ✅ **Mitigado.** M1–M3 cerrados en menos tiempo del previsto |
| Migración incompleta (claves SSH, campos de config) | Alto | ✅ **Mitigado.** SW-012 y SW-013 funcionan con datos reales |
| Vaultwarden (vault.disroot.org) difiere de bitwarden.com | Medio | Validar M4 contra ese servidor real |
| Semántica de sesiones SSH (ancestro PID) | Medio | Tests con OpenSSH real en M5 |
| FIDO2 en Rust inmaduro | Medio | Pospuesto a post-MVP; TOTP/email primero |
| GUI depende del agente | Medio | Implementar acciones IPC en M5/M7 y testear con integración |
| Protocolo IPC propio rompe interop con CLI Go | Bajo | Asumido por decisión de "importar y seguir"; el CLI Go no se usa tras migrar |

---

## 7. Criterios de éxito por etapa

- **M1:** vectores de prueba criptográficos pasan; cobertura ≥90% en `sw-crypto`.
- **M2:** `goldwarden.json` real parseado y serializado sin pérdida (13 campos PascalCase); campos descifrados con Argon2i + Tink ChaCha20-Poly1305; migración de ruta legacy con permisos 0700/0600 y corrección de bug; comando `silverwarden migrate` funcional con backup `goldwarden.json.bak-<timestamp>`.
- **M3:** el agente Rust arranca, el CLI `silverwarden` hace unlock→status→lock; importación de estado Go completada.
- **M4:** login + sync completos contra `vault.disroot.org` con cuenta de prueba; caché en disco con paridad de formato; CRUD de ciphers funcional; websocket recibiendo notificaciones; 2FA TOTP/email.
- **M5:** Servidor SSH Agent en `~/.silverwarden-ssh-agent.sock` (0600) con `russh`; `ssh-add -L` lista claves descifradas bajo demanda con fingerprints y comentarios idénticos a Go; `ssh -T git@github.com` y `git commit -S` firman con aprobación pinentry y sesiones (TTL 60 min); soporte completo de `ssh-add` (add/remove ciphers en servidor); acciones IPC para GUI (`ImportSSHKey`, `NewSSHKey`, `DeleteSSHKey`, `ListSSHKeys`); suite completa de interop con OpenSSH real.
- **M6:** ✅ sesión con TTL, biometría polkit, lock por inactividad/suspensión y `systemd --user` verificados.
- **M7 (GUI):** 🟡 en curso. Hecho: scaffold + status, desbloqueo con PIN, quickaccess, settings y login gráfico + 2FA (SW-065). Para cerrar: aprobación SSH gráfica (SW-066, único bloqueo del MVP), biometría (SW-067), SSH MD5 + renombrar (SW-068) y E2E (SW-069). Parcial: SSH Keys (SW-064, cubierta por SW-066/SW-068). Agente obligatorio.
- **M8–M10 (post-MVP):** criterios en `docs/backlog.md` por HU.

---

## 8. Estado de aprobación del plan

- [x] Arquitectura de crates aprobada (M1–M3 implementados).
- [x] Decisiones D-1 a D-10 aceptadas.
- [x] Decisiones D30–D48 aceptadas (ver sección 3).
- [x] Controles y umbrales de validación aceptados.
- [x] Estrategia de entrega/migración aceptada.
- [x] Backlog priorizado aceptado.
- [x] Arquitectura GUI (Opción A: cliente IPC del agente) aprobada.

---

## 9. Plan de M6 — Seguridad de sesión y sistema

### 9.1 Objetivo del Milestone
Completar e integrar las capacidades de seguridad de sesión en el agente daemon (`sw-agent`), incluyendo cacheo seguro de PIN en memoria, desbloqueo biométrico con Polkit en Linux, monitor de bloqueo automático por inactividad o suspensión del sistema, emisión de notificaciones de escritorio para acciones críticas, y servicio `systemd` para ejecución en segundo plano al login del usuario.

### 9.2 Dependencias
- **M5 cerrado:** Servidor SSH Agent, protocolos de aprobación y gestión de identidades verificados y aprobados con cobertura ≥85% en `sw-ssh-agent` y `sw-agent`.

### 9.3 Decisiones Técnicas (D-M6-*)

- **D-M6-1: Pincache en memoria.**
  El PIN se almacena temporalmente en memoria protegida por un TTL configurable (por defecto 5 minutos). Durante la ventana activa de TTL, las solicitudes que requieren PIN pueden autenticarse automáticamente. Al expirar el temporizador o al bloquearse el vault manualmente, el PIN se purga inmediatamente de memoria (`zeroize`).

- **D-M6-2: Biometría abstracta (`Biometrics`).**
  Definición de un trait `Biometrics` desacoplado de la plataforma:
  - Linux: Implementación mediante Polkit (`sw-systemauth` / D-Bus `org.freedesktop.PolicyKit1`).
  - macOS: TouchID (stubs/post-MVP).
  - Windows: Windows Hello (stubs/post-MVP).
  Si el sistema carece de biometría o el usuario cancela, se produce un fallback elegante a PIN.

- **D-M6-3: Lock por inactividad y suspensión (`MonitorIdle`).**
  Supervisión de inactividad de sesión mediante D-Bus (`org.freedesktop.login1`). Si el usuario bloquea la pantalla, el sistema entra en suspensión (`PrepareForSleep`), o transcurre un período de inactividad de $N$ minutos configurable, el daemon bloquea el vault y purga las sesiones activas en `SessionStore`.

- **D-M6-4: Notificaciones de escritorio (`Notifier`).**
  Trait `Notifier` en el crate `sw-notify` con soporte dual para Linux:
  1. XDG Desktop Portal (`org.freedesktop.portal.Notification`) para compatibilidad sandbox/Flatpak.
  2. D-Bus Notifications estándar (`org.freedesktop.Notifications`).
  Stubs para macOS/Windows. Notifica operaciones de firma SSH exitosas y eventos de bloqueo del vault.

- **D-M6-5: Integración Systemd de usuario.**
  Unidad de usuario `silverwarden.service` para `systemd --user` que levanta el agente daemon automáticamente tras el inicio de sesión gráfico. Integración sin requerir permisos root ni alterar el directorio global del sistema.

### 9.4 Historias de Usuario y Criterios de Cierre

#### [SW-050] PIN + Pincache en Agente
- **Alcance:** Implementación de estructura `PinCache` con TTL configurable (default 300s) dentro de `AgentState`. Métodos para almacenar PIN, verificar validez, reiniciar TTL en uso y limpieza segura con `zeroize`.
- **Criterios de cierre:**
  - Caché de PIN con expiración automática validada por tests de tiempo.
  - Limpieza forzada inmediata al invocar `Lock`.
  - Cobertura ≥85% en las nuevas rutas de código.

#### [SW-051] Biometría Polkit (Trait `Biometrics`)
- **Alcance:** Definición del trait `Biometrics` y su implementación Polkit para Linux en `sw-systemauth`/`sw-agent`. Manejo de diálogos de autenticación del sistema y fallback a PIN.
- **Criterios de cierre:**
  - Trait `Biometrics` con método `authenticate(&self, reason: &str) -> Result<bool, BiometricsError>`.
  - Implementación Polkit funcional en Linux con mocks para tests unitarios.
  - Fallback a solicitud de PIN estándar si no hay lector o el usuario declina.

#### [SW-052] Lock por Inactividad
- **Alcance:** Módulo `MonitorIdle` en el daemon que escucha señales D-Bus de `systemd-logind` (`PrepareForSleep`, `Lock`) y temporizador de inactividad sin actividad IPC.
- **Criterios de cierre:**
  - Bloqueo automático del vault al recibir señal de suspensión o bloqueo de pantalla.
  - Bloqueo tras $N$ minutos de inactividad configurables.
  - Tests unitarios con bus D-Bus mockeado.

#### [SW-053] Notificaciones (Portal / D-Bus)
- **Alcance:** Implementación real en `sw-notify` utilizando XDG Desktop Portal y D-Bus Notifications.
- **Criterios de cierre:**
  - Envío de notificaciones al firmar con clave SSH o al bloquearse el vault.
  - Fallback silencioso sin fallar la operación principal si el daemon de notificaciones no está disponible.
  - Pruebas unitarias completas con mock del backend de notificaciones.

#### [SW-054] Setup Systemd + Verificación Polkit
- **Alcance:** Generación e instalación de la unidad `silverwarden.service` (`systemd --user`) y validación de reglas Polkit asociadas.
- **Criterios de cierre:**
  - Archivo `silverwarden.service` generado y validado con `systemd-analyze verify`.
  - Comando CLI `silverwarden setup-systemd` (o equivalente) para habilitar el servicio.
  - Documentación de instalación y verificación en Linux.
---

## 10. Plan de cierre arquitectónico v3.1 — integrado

> Este apartado sustituye a `docs/05-plan-cierre.md` como **vista canónica y estado vivo**. El documento original queda como anexo histórico con el detalle de las 100 tareas y su evidencia.

### 10.1. Alcance

Cerrar la deuda **arquitectónica y de gates**, no la deuda funcional (esa vive en `docs/backlog.md` y `docs/deuda-tecnica.md`). Principios:

1. Archivos de producción > 800 líneas se dividen (aviso a partir de 500).
2. `AgentState` ≤ 6 campos por struct (`SecurityContext`, `SessionContext`, `DaemonServices`).
3. Un solo `VaultAgentServer` por proceso.
4. Contrato IPC tipado: nada de `serde_json::Value` en la frontera.
5. Frontend tipado: DTO Rust → comando Tauri → `ts-rs` → gateway.
6. Determinismo: `Clock` inyectable; sin `sleep` como sincronización.
7. Los gates viven en CI, no solo en local.
8. Cada decisión relevante deja ADR.

### 10.2. Estado por fase

| Fase | Contenido | Estado | Evidencia |
| --- | --- | --- | --- |
| 1 | `Clock`, `AgentState`, composición única, rutas | ✅ Cerrada | `docs/05-plan-cierre.md` §3; ADR-0004/0005/0008 |
| 2 | Modularización de monolitos y tests de caracterización | ✅ Cerrada | `docs/05-plan-cierre.md` §4 |
| 3 | Contrato IPC tipado, `ts-rs`, gateway y FSM | ✅ Cerrada | ADR-0001/0002/0006; `docs/03-ejecucion.md` |
| 4 | Scripts, CI, `cargo audit`, tamaño y tipos | 🟡 **Solo 4.2.7** | §10.3 |
| 5 | ADRs, README, Docker y documentación | ✅ Cerrada | ADR-0001…0009; `docs/04-validacion.md` §Fase 5 |
| 9 | Disposición de deuda técnica | ✅ Cerrada | `docs/deuda-tecnica.md` |

### 10.3. Tarea abierta: 4.2.7 — Verificación de CI

- **Estado:** Pendiente (bloqueada por push/PR real; no se puede cerrar en local).
- **Objetivo:** demostrar que los gates fallan cuando deben y que los 5 jobs son obligatorios para mergear.
- **Pasos:**
  1. Abrir un PR de prueba contra `develop` con un archivo de producción de 801 líneas; comprobar que `size` falla.
  2. Abrir un PR con un tipo TS desactualizado; comprobar que `gui` falla.
  3. Abrir un PR con una vulnerabilidad no ignorada; comprobar que `audit` falla.
  4. Cerrar los PRs de prueba sin mergear.
  5. En GitHub, configurar branch protection en `main` y `develop` exigiendo `backend`, `coverage`, `audit`, `size` y `gui`.
- **Verificación:** los 3 PRs de prueba fallan en el job correcto y un PR limpio pasa los 5 jobs; capturas/enlaces en `docs/04-validacion.md`.
- **DoD:** los 5 jobs son obligatorios para mergear en `main` y `develop`.
- **Bloqueo conocido:** requiere credenciales y push del usuario; no se puede ejecutar desde el entorno local.

### 10.4. Definition of Done global

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/check-file-size.sh
python3 ./scripts/coverage-production.py
cargo audit
pnpm --dir crates/sw-gui install --frozen-lockfile
pnpm --dir crates/sw-gui check
pnpm --dir crates/sw-gui test
pnpm --dir crates/sw-gui build
cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml --locked
git diff --exit-code crates/sw-gui/src/lib/types/generated/
git status --porcelain
```

Además, por tarea: criterio cumplido, tests unitarios y de borde, test de contrato si cruza frontera, `clippy`/`fmt` limpios, cobertura sin bajar, documentación/ADR actualizado, sin `TODO` sin issue y evidencia real en `docs/03-ejecucion.md`.

### 10.5. Deuda técnica

La disposición de las 12 fichas abiertas y 24 cerradas está en `docs/deuda-tecnica.md`. Resumen:

- **Cerradas por este plan:** DT-5, DT-7, DT-12, DT-13, DT-19, DT-20, DT-33, DT-34, DT-35, DT-38, DT-40, DT-41, DT-42.
- **Mitigada, se mantiene:** DT-16.
- **Diferidas fuera de alcance/post-MVP:** DT-2, DT-14, DT-15, DT-21, DT-22, DT-24, DT-25, DT-26, DT-36, DT-37, DT-39.

### 10.6. Orden de cierre

1. Cerrar **4.2.7** con PRs de prueba y branch protection.
2. Terminar M7 en el orden de `docs/backlog.yaml`: **SW-066** (aprobación SSH gráfica, único bloqueo) → **SW-067** (biometría) → **SW-068** (MD5 + rename) → **SW-069** (E2E).
3. Pasar a `docs/backlog.yaml` en el orden definido (M8 → M9 → M10).
4. No se considera cerrado el plan hasta que §10.4 esté en verde en CI y §10.3 esté completo.
