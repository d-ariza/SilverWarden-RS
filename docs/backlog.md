# Backlog — silverWarden-rs (MVP)

**Fecha:** 2026-12-08 · **Estado general:** 🟢 M1–M6 cerradas; M7 ~90 % (solo SW-066 bloquea el MVP); M8–M10 planificadas.
**Convenciones:** ID `SW-NNN` · Estados: `Pendiente` / `En curso` / `En revisión` / `Hecho` / `Bloqueado`
**Prioridad:** P0 (MVP) > P1 (post-MVP inmediato) > P2 (post-MVP lejano)
**Camino crítico MVP:** M1 → M2 → M3 → M4 → M5 (cripto → migración → agente → vault/API → SSH agent)
**Interfaz del MVP:** CLI (`silverwarden`) + GUI Tauri (M7, adelantada a MVP).
**Cola ejecutable para IA:** `docs/backlog.yaml` (fuente de verdad para el agente develop).
**Licencia:** GPL-3.0

## Reglas de cierre (aplican a todas las historias)

Una historia pasa a `Hecho` solo cuando:

1. Todos sus criterios de aceptación se cumplen y están verificados.
2. Los controles obligatorios del plan pasan: `cargo test` (100%), cobertura (≥85% global núcleo, ≥90% en `sw-crypto`), `clippy -D warnings` (0), `rustfmt --check` (0), `cargo audit` (0 crit/high).
3. Hay evidencia registrada en `docs/03-ejecucion.md`: comandos ejecutados y su salida real.
4. El usuario revisa y acepta el incremento.
5. No se reporta como exitoso nada que no se haya ejecutado. `No ejecutado` ≠ `Aprobado`.
6. **A partir de M6, ninguna historia se cierra sin tests unitarios y tests de casos borde (edge cases) documentados.**

## Formato canónico de tarea (modo IA)

Toda HU pendiente debe poder ejecutarse sin preguntas. Plantilla:

```markdown
### [SW-NNN] Título corto

**Estado:** Pendiente | En curso | En revisión | Hecho (YYYY-MM-DD)
**Prioridad:** P0 | P1 | P2
**Depende de:** SW-NNN, SW-NNN | —
**Objetivo:** resultado verificable en una frase.
**Contexto:** qué existe hoy y qué falta (rutas concretas).
**Archivos:** rutas que se tocan (crear/modificar).
**Pasos:** 1. … 2. … 3. …
**Verificación:** comando → resultado esperado.
**DoD:** criterios de aceptación verificables.
**Evidencia:** enlace/sección de `docs/03-ejecucion.md` al cerrar.
```

Reglas de ejecución para el agente develop:

1. Tomar la primera HU de `docs/backlog.yaml` cuyo estado sea `Pendiente` y cuyas dependencias estén `Hecho`.
2. Crear rama `feature/SW-NNN-slug` desde `develop`.
3. Implementar **solo** esa HU; no mezclar deuda ajena.
4. Ejecutar la verificación de la ficha y los gates globales.
5. Registrar evidencia en `docs/03-ejecucion.md`, actualizar `docs/backlog.md` y `docs/backlog.yaml` (estado + fecha).
6. Abrir PR contra `develop`; no mergear sin los 5 jobs de CI en verde.

## Cola ejecutable (modo IA)

> Detalle completo, dependencias y criterios en `docs/backlog.yaml`. Esta tabla es el índice humano. **La ficha YAML es la versión canónica ejecutable**: si el texto de una HU difiere, manda el YAML.
>
> Gate transversal **PLAN-4.2.7** (verificación de CI + branch protection) está `Bloqueado` hasta que el usuario pueda hacer push/PR; no bloquea la implementación local de las HUs.

| # | HU | Prioridad | Depende de | Superficie principal | Verificación |
| --- | --- | --- | --- | --- | --- |
| 1 | SW-066 Aprobación SSH gráfica | P1 (MVP) | SW-045 (cierra remanente de SW-064) | `sw-vault-agent/approval.rs`, `sw-ssh-agent`, `sw-gui` | modal real + timeout/denegación + fallback pinentry |
| 2 | SW-067 Biometría en GUI | P2 | SW-061 | `sw-ipc`, `sw-agent`, `sw-gui/routes/login` | `has_biometrics` + fallback PIN |
| 3 | SW-068 SSH MD5 + rename | P2 | — (cierra remanente de SW-064) | `sw-ipc/dto.rs`, `sw-agent/handlers/ssh.rs`, `sw-gui/routes/ssh` | MD5 = `ssh-keygen -l -E md5` |
| 4 | SW-069 E2E de M7 | P1 | SW-065…SW-068 | `sw-gui/e2e`, CI `gui` | Playwright verde |
| 5 | PLAN-ART-01 Artefactos Linux on-demand | P2 | — | `.github/workflows/package.yml` | run manual → artifacts CLI + `.deb` |
| 6 | SW-070 TOTP real | P1 | SW-062 | `sw-vault`, `sw-agent`, `sw-gui/routes/vault` | vectores RFC 6238; secreto no serializado |
| 7 | SW-071 Autotipo X11 | P2 | SW-062 | `sw-autotype`, `sw-cli`, `sw-ipc` | Xvfb + fallback portapapeles |
| 8 | SW-072 Autotipo Wayland | P2 | SW-071 | `sw-autotype` (`ashpd`) | GNOME/KDE + permiso denegado |
| 9 | SW-080 Bridge native-messaging | P2 | SW-067 | `sw-browserbiometrics`, `sw-agent` | framing + allowlist + sin secretos |
| 10 | SW-081 Instalación de navegadores | P2 | SW-080 | `sw-cli`, `sw-browserbiometrics` | `install/uninstall/status` con `TempDir` |
| 11 | SW-082 E2E extensión Chrome | P2 | SW-080, SW-081 | `sw-gui/e2e` o procedimiento manual | flujo login → biometría → aprobación |
| 12 | SW-090 macOS | P2 | SW-067 | `sw-systemauth`, `sw-crypto`, `sw-gui/src-tauri`, CI | `cargo test`/`clippy` en macOS; `.dmg` |
| 13 | SW-091 Windows | P2 | SW-080 | `sw-ipc`, `sw-client`, `sw-agent`, CI | named pipes + tests Windows |
| 14 | SW-095 Release | P2 | SW-090, SW-091 | `.github/workflows/release.yml` | tag → artefactos + checksums |
| 15 | SW-092 crates.io | P2 | SW-095 | `Cargo.toml` por crate | `cargo publish --dry-run` |
| 16 | SW-093 Flatpak | P2 | SW-095 | manifiesto Flatpak, `desktop`, AppStream | `flatpak-builder` + arranque |

---

## M1 — Núcleo criptográfico `sw-crypto` (P0 — MVP)

### [SW-001] Memoria segura bloqueada

**Historia:** Como desarrollador de silverWarden-rs, quiero una abstracción de memoria bloqueada para que los secretos (claves, contraseñas, PIN) no se filtren a swap ni a core dumps.

**Alcance:** trait `LockedBuffer` con dos implementaciones: `MemLockedBuffer` (mlock + MADV_DONTDUMP vía `rustix` + `zeroize`) y `MemoryBuffer` (sin mlock, paridad con el flag `useMemguard=false` de Go). Wipe explícito. Tests.

**Criterios de aceptación:**
- Existe el trait y las dos implementaciones; compilan en Linux.
- Test que verifica que el buffer bloqueado no aparece en core dump (o que mlock se invoca).
- `wipe()` pisa los bytes (verificado por test que comprueba que el contenido ya no es el original).
- `zeroize` se invoca en `Drop`.

**Cierre:** los 4 criterios pasan en CI; cobertura del crate ≥90%; evidencia en `03-ejecucion.md`.

**Depende de:** — · **Estado:** Hecho

---

### [SW-002] EncString: parser y serializador

**Historia:** Como núcleo criptográfico, quiero parsear y serializar `EncString` con el formato exacto de Bitwarden, para poder leer y escribir datos cifrados compatibles.

**Alcance:** tipo `EncString` con formato `tipo.iv|ct|mac` en base64; tipos 0 (`AesCbc256_B64`), 1 (`AesCbc128_HmacSha256_B64`), 2 (`AesCbc256_HmacSha256_B64`); errores en formatos inválidos; `IsNull()`.

**Criterios de aceptación:**
- Roundtrip parse→serialize con strings reales extraídos de un vault.
- Rechaza tipos desconocidos y partes faltantes con error tipado.
- `IsNull()` equivalente al de Go.
- Fuzz target sin crashes en corpus semilla.

**Cierre:** criterios pasan; fuzz target en repo; evidencia en `03-ejecucion.md`.

**Depende de:** — · **Estado:** Hecho

---

### [SW-003] KDF Bitwarden (argon2id / pbkdf2)

**Historia:** Como núcleo criptográfico, quiero derivar la master key desde la contraseña maestra con los parámetros que envía el servidor, para autenticarme igual que el cliente oficial.

**Alcance:** derivación según `KDFConfig` de prelogin (argon2id y pbkdf2), paridad de parámetros con Go.

**Criterios de aceptación:**
- Vectores de prueba conocidos de Bitwarden producen la misma master key que el código Go.
- Soporta ambos tipos de KDF (argon2id, pbkdf2).
- Parámetros (t, m, p, salt) leídos del prelogin, no hardcodeados.

**Cierre:** vectores cruzados Go↔Rust pasan; evidencia en `03-ejecucion.md`.

**Depende de:** SW-001 · **Estado:** Hecho (2026-10-13)

---

### [SW-004] Jerarquía de claves (HKDF stretch)

**Historia:** Como núcleo criptográfico, quiero derivar las claves de cifrado y MAC desde la master key, para descifrar el vault.

**Alcance:** `stretchKey` con HKDF-SHA256 (paridad con `keyhierarchy.go`), claves enc/mac de 32 bytes.

**Criterios de aceptación:**
- Bytes idénticos a Go para la misma entrada.
- Claves enc y mac separadas correctamente.

**Cierre:** vectores cruzados pasan; evidencia en `03-ejecucion.md`.

**Depende de:** SW-003 · **Estado:** Hecho (2026-10-13)

---

### [SW-005] Cifrado simétrico EncryptWith/DecryptWith

**Historia:** Como núcleo criptográfico, quiero cifrar y descifrar con AES-CBC-256 + HMAC-SHA256, para leer y escribir datos del vault con paridad criptográfica.

**Alcance:** AES-CBC-256 + PKCS7; verificación HMAC-SHA256 (msg = IV‖CT) antes de descifrar; tipo 0 sin MAC (warning, como Go).

**Criterios de aceptación:**
- Roundtrip encrypt→decrypt.
- MAC inválida → error (no se descifra).
- Mismo ciphertext que Go para mismo plaintext/IV en vector fijo.
- Fuzz target sin crashes.

**Cierre:** criterios pasan; evidencia en `03-ejecucion.md`.

**Depende de:** SW-002, SW-004 · **Estado:** Hecho (2026-10-13)

---

### [SW-006] RSA legacy OAEP-SHA1

**Historia:** Como núcleo criptográfico, quiero descifrar claves asimétricas legacy de Bitwarden, para poder descifrar el `encKey` de una cuenta que lo use.

**Alcance:** `EncryptWithAsymmetric`/`DecryptWithAsymmetric` con claves PKCS#8/PKIX, prefijo `4.` base64 (paridad `encstring.go`).

**Criterios de aceptación:**
- Descifra un `encKey` real de sync de Bitwarden (fixture de prueba, sin secretos reales).
- Formato de salida compatible con Go.

**Cierre:** criterio pasa con fixture; evidencia en `03-ejecucion.md`.

**Depende de:** SW-001 · **Estado:** Hecho (2026-10-13)

---

### [SW-007] Suite de fuzzing en sw-crypto

**Historia:** Como responsable de calidad, quiero fuzzing continuo en los parsers criptográficos, para detectar crashes y comportamientos inesperados antes de producción.

**Alcance:** targets fuzz para parser EncString y `DecryptWith`; corpus semilla en repo; ejecución 5 min en CI main.

**Criterios de aceptación:**
- Al menos 2 targets fuzz activos.
- CI corre 5 min en main sin crashes.
- Corpus semilla versionado.

**Cierre:** CI verde con fuzz; evidencia en `03-ejecucion.md`.

**Depende de:** SW-002, SW-005 · **Estado:** Hecho (2026-10-13)

---

### Estado de M1

| Historia | Estado |
|---|---|
| SW-001 Memoria segura | ✅ Hecho |
| SW-002 EncString | ✅ Hecho |
| SW-003 KDF | ✅ Hecho |
| SW-004 Jerarquía de claves | ✅ Hecho |
| SW-005 Cifrado simétrico | ✅ Hecho |
| SW-006 RSA legacy | ✅ Hecho |
| SW-007 Fuzzing | ✅ Hecho |

*7 de 7 de M1 completadas. Milestone M1 (Criptografía y Memoria Segura) 100% completado.*


---

## M2 — Config + migración `sw-config` (P0 — MVP)

### Decisiones técnicas aplicadas (M2)

- **D30:** KDF del config usa **Argon2i** (no id), $t=2, m=2048\text{ (2 GiB)}, p=8$ con salt = bytes de `DeviceUUID`.
- **D31:** Cifrado ChaCha20-Poly1305 con **formato Tink exacto** (cabecera de 5 bytes: `0x00` + key ID 4 bytes `0x00000000` + nonce 12 bytes + ciphertext + tag Poly1305 16 bytes). Implementación con crate `tink-rust` o wrapper `TinkChaCha20Poly1305` sobre RustCrypto. Los strings cifrados en `goldwarden.json` son este blob binario codificado en base64.
- **D32:** `ConfigKeyHash` = `hex(SHA3-256(key_derivado))` con verificación y comparación en tiempo constante (`subtle::ConstantTimeEq`).
- **D33:** Escritura atómica de archivos (archivo temporal + rename atómico) para evitar el bug de pérdida o corrupción de datos de Go.
- **D34:** La migración de ruta legacy devuelve `Ok` si el rename tiene éxito, corrigiendo el bug de Go que devolvía error tras mover el archivo.
- **D35:** `SW-013` realiza la migración del estado local con backup. La descarga y sincronización completa de claves SSH y ciphers se realiza en M4 (`silverwarden sync`), usando el export de Bitwarden como base.

---

### [SW-010] Estructura ConfigFile con serde

**Historia:** Como usuario migrante, quiero que silverWarden-rs lea y escriba mi `goldwarden.json` existente sin pérdida de datos, para mantener compatibilidad total con la configuración de Goldwarden.

**Alcance:**
- Struct `ConfigFile` con los 13 campos exactos del código Go (`IdentityUrl`, `ApiUrl`, `NotificationsUrl`, `VaultUrl`, `DeviceUUID`, `EncryptedClientID`, `EncryptedClientSecret`, `EncryptedPin`, `ConfigKeyHash`, `LoginToken`, `RuntimeConfig`, `DeviceName`, `LastSynced`).
- Struct `LoginToken` con los 5 campos JSON (`AccessToken`, `ExpiresIn`, `TokenType`, `RefreshToken`, `Key`).
- Struct `RuntimeConfig` para configuración en tiempo de ejecución.
- Serde: `#[serde(rename_all = "PascalCase")]` para paridad exacta con el JSON de Go.
- Defaults: URLs por defecto (`vault.bitwarden.com`, etc.), `DeviceUUID` v4 aleatorio, campos cifrados como strings vacíos.
- Escritura atómica de archivos (D33): tempfile + rename en el mismo directorio.

**Criterios de aceptación:**
- Parsear el `goldwarden.json` real sin pérdida de campos.
- Verificar que el JSON se serializa y deserializa de manera idéntica y estable (roundtrip completo sin pérdida de datos).
- Defaults coinciden exactamente con los de Go.
- Escritura atómica previene corrupción de archivo.

**Cierre:** criterios pasan con fixture real y tests de roundtrip; evidencia en `03-ejecucion.md`.

**Depende de:** — · **Estado:** Hecho (2026-10-18)

---

### [SW-011] Cifrado de campos de config

**Historia:** Como usuario, quiero que mis datos sensibles en config sigan cifrados con mi PIN bajo el formato Tink ChaCha20-Poly1305, para que nadie los lea sin desbloquear y mantengan compatibilidad con Goldwarden.

**Alcance:**
- Derivación de clave (D30): `Argon2i` (variante `i`, no `id`), password = PIN, salt = bytes de `DeviceUUID`, $t=2, m=2048\text{ (2 GiB)}, p=8$.
- Hash del PIN (D32): `hex(SHA3-256(derived_key))` y verificación en tiempo constante con `subtle::ConstantTimeEq`.
- Cifrado con formato Tink exacto (D31): cabecera de 5 bytes (`0x00` + key ID `0x00000000`) + nonce de 12 bytes + ciphertext + tag Poly1305 de 16 bytes. El archivo almacena estos blobs binarios codificados en base64 estándar. Uso de `tink-rust` o wrapper `TinkChaCha20Poly1305` sobre RustCrypto.
- Métodos del config: `encrypt_string`, `decrypt_string`, `VerifyPin`, `UpdatePin`, `Unlock`.

**Criterios de aceptación:**
- Desbloquear `goldwarden.json` real con el PIN real.
- Verificar que un PIN incorrecto falla sin timing leak.
- `UpdatePin` re-deriva la clave y re-cifra todos los campos sensibles (`EncryptedClientID`, `EncryptedClientSecret`, `EncryptedPin`).
- Formato binario coincide byte a byte con Tink (5B cabecera + 12B nonce + CT + 16B tag).

**Cierre:** criterios pasan con fixture real y PIN real/inválido; evidencia en `03-ejecucion.md`.

**Depende de:** SW-001, SW-010 · **Estado:** Hecho (2026-10-18)

---

### [SW-012] Lectura + migración de path viejo

**Historia:** Como usuario con instalación previa, quiero que mi configuración se migre de `~/.config/goldwarden.json` a `~/.config/goldwarden/goldwarden.json` con permisos estrictos y sin errores, para asegurar la continuidad de mis datos.

**Alcance:**
- Detección de ruta legacy: buscar `~/.config/goldwarden.json` y moverlo a `~/.config/goldwarden/goldwarden.json`.
- Crear el directorio padre con permisos `0700`.
- Archivo con permisos `0600`.
- Arreglo de bug de Go (D34): si el archivo viejo existe, el nuevo no, y el rename es exitoso, devolver `Ok(())` (en Go retornaba error al buscar el archivo viejo tras el movimiento).

**Criterios de aceptación:**
- Probar con directorio falso y fixtures simulando rutas legacy y nuevas.
- Permisos de directorio `0700` y archivo `0600` verificados.
- Devolución limpia de `Ok(())` en rename exitoso.
- No se sobrescribe destructivamente si el archivo de destino ya existe.

**Cierre:** criterios pasan con tests de filesystem; evidencia en `03-ejecucion.md`.

**Depende de:** SW-010 · **Estado:** Hecho (2026-10-18)

---

### [SW-013] Comando `silverwarden migrate` con backup

**Historia:** Como usuario migrante, quiero un comando explícito `silverwarden migrate` que importe mi configuración local desde Goldwarden Go, cree un backup preventivo y valide el desbloqueo, indicándome los pasos siguientes para sincronizar el vault.

**Alcance:**
- Backup preventivo obligatorio: crear `goldwarden.json.bak-<timestamp>` antes de modificar nada en disco.
- Migración local: importar el config al nuevo path y verificar que se puede desbloquear con el PIN.
- Delimitación de alcance Vault y SSH (D35): dado que no residen en texto claro en disco (o no deben presumirse locales), `SW-013` concluye con el mensaje informativo: *"Configuración migrada. Ejecuta silverwarden sync (M4) para descargar tus claves SSH y contraseñas."* La descarga completa de ciphers y claves SSH se realiza en M4.

**Criterios de aceptación:**
- Backup `goldwarden.json.bak-<timestamp>` creado y verificado antes de operar.
- Migración e importación del config verificadas con desbloqueo por PIN.
- Mensaje exacto de instrucción para `silverwarden sync` (M4) emitido en stdout.
- Simulación de migración desde cero con archivo de prueba exitosa.
- Procedimiento de rollback documentado y probado.

**Cierre:** criterios pasan con simulación completa de migración; evidencia en `03-ejecucion.md`.

**Depende de:** SW-011, SW-012 · **Estado:** Hecho (2026-10-18)

---

## M3 — Agente + IPC `sw-ipc`, `sw-agent`, `sw-systemauth`, `sw-cli` (P0 — MVP)

### [SW-020] Protocolo IPC propio (`sw-ipc`)

**Historia:** Como agente y cliente CLI/GUI, quiero un protocolo IPC tipado, estructurado y versionado, para que la comunicación sea segura, robusta y libre de complejidades legacy.

**Alcance:**
- Struct `IpcMessage`:
  ```rust
  #[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
  pub struct IpcMessage {
      pub action: String,       // "Status", "Unlock", etc.
      pub payload: serde_json::Value,
  }
  ```
- Framing: Prefijo de longitud `u32` big-endian seguido de JSON en UTF-8. Buffer máximo definido de 4 MB; error controlado si se excede.
- Handshake y versionado: El cliente envía la versión de protocolo en el handshake inicial; el agente valida compatibilidad de versión.
- Decisión de diseño: Protocolo IPC propio en JSON limpio (sin tabla hash FNV-1a de Go).

**Criterios de aceptación:**
- Serialización y deserialización roundtrip de `IpcMessage` con framing length-prefixed.
- Límite de buffer de 4 MB respetado estrictamente; rechazo controlado con error tipado.
- Handshake con validación de versión semántica de protocolo.
- Manejo de payloads malformados sin panics.

**Cierre:** criterios pasan con tests unitarios y de framing; evidencia en `03-ejecucion.md`.

**Depende de:** — · **Estado:** Hecho (2026-10-19)

---

### [SW-021] Socket Unix del agente (`sw-agent`)

**Historia:** Como CLI, quiero conectarme al daemon `sw-agent` a través de un socket Unix con permisos restrictivos y gestión de sockets huérfanos, para garantizar comunicaciones locales exclusivas y resilientes.

**Alcance:**
- Ruta del socket: `~/.silverwarden.sock`.
- Permisos de seguridad: creado exclusivamente con permisos Unix `0600` (solo el usuario propietario tiene acceso).
- Ciclo de conexión: el agente escucha en el socket, acepta conexiones, procesa un mensaje por conexión y responde (arquitectura request-response limpia).
- Resiliencia y casos borde: detección de socket huérfano dejado por crash o terminación abrupta; verificación activa de proceso escuchando y reemplazo limpio si está huérfano.
- Limpieza en apagado: remoción ordenada del socket al cerrar el agente.

**Criterios de aceptación:**
- Socket creado en `~/.silverwarden.sock` con permisos `0600`.
- Conexión cliente/servidor funcional con procesamiento de request-response.
- Detección y recuperación automática de sockets huérfanos inactivos sin colisión.
- Cierre ordenado y eliminación de archivo socket.

**Cierre:** criterios pasan con tests de conexión y recuperación; evidencia en `03-ejecucion.md`.

**Depende de:** SW-020 · **Estado:** Hecho (2026-10-19)

---

### [SW-022] CallingContext y resolución de procesos (`sw-systemauth`)

**Historia:** Como agente, quiero inspeccionar de forma fidedigna y segura las credenciales y la jerarquía de procesos del cliente conectado, para aplicar políticas de autorización contextuales robustas.

**Alcance:**
- Credenciales del socket peer: extracción de UID y PID mediante `nix` o `rustix` (`SO_PEERCRED`).
- Jerarquía de procesos: resolución de PPID, Grand-PPID y nombre de ejecutable leyendo `/proc/<pid>/stat`, y ruta completa mediante `/proc/<pid>/exe`.
- Caso borde Git (anclaje): si el ejecutable es `ssh` o `ssh-keygen` y su padre es `git`, el contexto se ancla al proceso `git` (paridad funcional con Go).
- Seguridad extra: si la lectura de `/proc` falla o no se tienen permisos suficientes, el contexto falla de forma segura estableciendo `authenticated: false`.

**Criterios de aceptación:**
- Extracción correcta de UID, PID, PPID, Grand-PPID y ejecutable desde el socket.
- Anclaje de contexto al proceso `git` cuando invoca comandos SSH auxiliares.
- Comportamiento seguro ante denegación o inaccesibilidad de `/proc`.

**Cierre:** criterios pasan con tests simulados de procesos y socket; evidencia en `03-ejecucion.md`.

**Depende de:** SW-021 · **Estado:** Hecho (2026-10-20)

---

### [SW-023] Session store endurecido (`sw-systemauth`)

**Historia:** Como agente, quiero gestionar sesiones de autenticación contextuales en memoria con TTL y validación estricta de jerarquía de procesos, para evitar aprobaciones redundantes sin comprometer la seguridad frente a procesos hermanos o reutilización de PIDs.

**Alcance:**
- Struct `Session`: `pid`, `ppid`, `grand_ppid`, `expires_at`, `session_type` (`AccessVault`, `SSHKey`, `Pin`). TTL estándar de 60 minutos.
- Endurecimiento de sesiones (D36 — superior a Go):
  - **Para `AccessVault` y `Pin`:** validación estricta de los 3 PIDs (PID exacto, PPID y Grand-PPID). Si el proceso muere y su PID es reciclado por el SO, la sesión expira inmediatamente.
  - **Para `SSHKey`:** coincidencia laxa por tipo de sesión (`session_type == SSHKey`) permitida **únicamente** si el ejecutable solicitante es un cliente SSH/Git conocido (`ssh`, `ssh-keygen`, `git`) para preservar la experiencia fluida de firma de commits; para cualquier otro binario, se exige validación estricta de los 3 PIDs.
- Wipe de seguridad: ante cualquier evento de bloqueo (`lock`), todas las sesiones activas en el store son purgadas de inmediato.

**Criterios de aceptación:**
- Expiración estricta por TTL (60 min).
- Coincidencia exacta de jerarquía (PID, PPID, Grand-PPID) requerida para `AccessVault` y `Pin`.
- Excepción laxa de `SSHKey` restringida a binarios `ssh`, `ssh-keygen`, `git`.
- Purga total de sesiones tras llamada a `lock`.

**Cierre:** pruebas unitarias de política de sesiones pasando; evidencia en `03-ejecucion.md`.

**Depende de:** SW-022 · **Estado:** Hecho (2026-10-20)

---

### [SW-024] Actions Registry del agente (`sw-agent`)

**Historia:** Como agente, quiero un registro modular de acciones (`ActionsRegistry`), para procesar comandos tipados despachando el estado del vault y el contexto del llamante a sus respectivos handlers.

**Alcance:**
- Definición de tipos y handlers:
  ```rust
  pub type ActionFn = Box<dyn Fn(IpcMessage, &Arc<RwLock<AgentState>>, &CallingContext) -> Result<IpcMessage, AgentError> + Send + Sync>;
  pub struct ActionsRegistry {
      actions: HashMap<String, ActionFn>,
  }
  ```
- Acciones mínimas implementadas:
  - `Status`: reporta si el vault está bloqueado/desbloqueado, versión del agente y estado general.
  - `Unlock`: recibe PIN, verifica contra `sw-config`, deriva clave y pasa a estado desbloqueado.
  - `Lock`: borra la clave de memoria (`zeroize`/`LockedBuffer`) y purga todas las sesiones en `sw-systemauth`.
  - `PinSet` / `PinUpdate`: actualiza PIN y recifra el archivo de configuración delegando en `sw-config`.
  - `ConfigGet` / `ConfigSet`: consulta y actualiza parámetros de URLs o configuración general.

**Criterios de aceptación:**
- Despacho determinista de cada acción registrada con respuesta tipada.
- Acción desconocida retorna error controlado sin panic.
- `Lock` limpia efectivamente la clave de memoria y el store de sesiones.

**Cierre:** criterios pasan con tests de registro y handlers; evidencia en `03-ejecucion.md`.

**Depende de:** SW-021, SW-023, SW-011 · **Estado:** Hecho (2026-10-20)

---

### [SW-025] CLI `silverwarden` y daemonización (`sw-cli`)

**Historia:** Como usuario, quiero interactuar con el agente a través del CLI `silverwarden` con subcomandos claros, gestión del daemon y advertencias ante procesos conflictivos, para operar mi bóveda de forma segura y sencilla.

**Alcance:**
- Subcomandos `clap`:
  - `silverwarden migrate`: migración de configuración existente con backup.
  - `silverwarden status`: consulta estado del daemon y vault.
  - `silverwarden unlock [--pin <pin>]`: desbloqueo interactivo o por parámetro.
  - `silverwarden lock`: bloqueo inmediato del vault.
  - `silverwarden pin set` / `pin update`: gestión de PIN de bóveda.
  - `silverwarden agent start`: arranca el agente (daemoniza o bucle foreground).
- Detección de daemon inactivo: si `~/.silverwarden.sock` no existe, mostrar:
  `"El agente no está corriendo. Ejecuta 'silverwarden agent start'"`
- Detección de Goldwarden Go activo (D37): si se detecta `~/.goldwarden.sock` activo, mostrar advertencia clara:
  `"Goldwarden Go está corriendo. Te recomendamos detenerlo para evitar conflictos de estado"`

**Criterios de aceptación:**
- Subcomandos de CLI funcionales contra el agente vía socket Unix.
- Mensaje informativo claro cuando el agente no está corriendo.
- Advertencia emitida si el socket legacy de Go está activo.
- Flujo manual E2E de unlock → status → lock verificado.

**Cierre:** flujo CLI manual y unitario verificado; evidencia en `03-ejecucion.md`.

**Depende de:** SW-024 · **Estado:** Hecho (2026-10-20)

---

## M4 — Vault + API Bitwarden `sw-vault`, `sw-bitwarden-api` (P0 — MVP)

**Orden de Implementación:**
1. **[SW-030]** HTTP autenticado + Refresh Token (`sw-bitwarden-api`) $\rightarrow$ Base para todo el transporte.
2. **[SW-031]** Modelos SyncData/Cipher (`sw-vault`) $\rightarrow$ Base para estructurar el vault y ciphers.
3. **[SW-033]** Login (`sw-bitwarden-api`) $\rightarrow$ Flujo de obtención de tokens y claves del perfil.
4. **[SW-032]** Sync completo + Caché en disco (`sw-vault`, `sw-bitwarden-api`) $\rightarrow$ Población del vault y persistencia offline.
5. **[SW-036]** CRUD de ciphers (`sw-bitwarden-api`, `sw-vault`) $\rightarrow$ Operaciones y filtros sobre el vault activo.
6. **[SW-035]** Websocket de notificaciones (`sw-bitwarden-api`) $\rightarrow$ Sincronización en tiempo real vía hub.
7. **[SW-034]** 2FA (`sw-bitwarden-api`) $\rightarrow$ Integración de TOTP/Email en login (FIDO2 diferido).

---

### [SW-030] HTTP autenticado + refresh de token

**Historia:** Como núcleo de API, quiero un cliente REST autenticado con refresh automático, para que las operaciones contra el servidor no fallen por token caducado.

**Crate:** `sw-bitwarden-api`.  
**Dependencias:** `reqwest` (workspace), `tokio`, `serde_json`, `base64` (Auth-Email).

**Diseño técnico:**
- Struct `AuthenticatedClient` que envuelve un `reqwest::Client` y un `Arc<Mutex<LoginToken>>`.
- Método `fetch_with_auth(&self, method, url, body) -> Result<Response, ApiError>`.
- Inyección estricta de headers:
  - `Authorization: Bearer <token>`
  - `User-Agent: silverwarden/0.0.1`
  - `Device-Type: 10`
  - `Bitwarden-Client-Name: silverwarden`
  - `Bitwarden-Client-Version: 0.0.1`
- Si el cuerpo es `url::FormUrlEncoded`, añade cabecera `Auth-Email: base64(email)`.
- Si la respuesta es `401 Unauthorized`, realiza refresh automático del token protegido con `Mutex` (evitando ráfagas concurrentes) y reintenta la petición.

**Criterios de aceptación:**
- Mock server (wiremock/httpmock) simulando 401 y reintento exitoso 200.
- Headers exactos verificados.
- Token refrescado y persistido en memoria.

**Depende de:** SW-010 · **Estado:** Hecho (2026-10-24)

---

### [SW-031] Modelos SyncData/Cipher

**Historia:** Como núcleo de vault, quiero modelar toda la jerarquía de sync con paridad estricta con Bitwarden y Goldwarden Go, para representar el vault en memoria con fidelidad.

**Crate:** `sw-vault`.  
**Diseño técnico:**
- Structs serde con paridad de Go: `SyncData`, `Profile`, `Organization`, `Folder`, `Cipher`, `LoginCipher`, `Card`, `Identity`, `SSHKeyCipher`, `Field`, `URI`.
- Inclusión de `#[serde(default)]` en campos opcionales y `#[serde(rename_all = "camelCase")]` (wire format de Bitwarden).
- Soporte e integración nativa con `EncString` (SW-002) para todos los campos cifrados.

**Criterios de aceptación:**
- Deserialización completa y sin pérdidas de un JSON real de `/sync`.
- Serialización y deserialización roundtrip estable.
- Campos desconocidos o extensiones manejados sin panic.

**Depende de:** SW-002 · **Estado:** Hecho (2026-10-24)

---

### [SW-033] Login

**Historia:** Como usuario, quiero iniciar sesión con contraseña maestra y correo, derivando las claves necesarias para autenticarme y descifrar la clave simétrica del usuario.

**Crate:** `sw-bitwarden-api`.  
**Diseño técnico:**
- `prelogin(email) -> Result<KdfConfig, ApiError>`: `POST /accounts/prelogin`.
- `derive_master_key(password, email, kdf_config)`: delega en `sw_crypto::derive_master_key`.
- `derive_master_password_hash(master_key, password) -> String`: PBKDF2-HMAC-SHA256 con 1 iteración sobre bytes de masterKey y password, codificado en base64 (paridad exacta con Go).
- `login_with_password(email, master_password_hash, device_uuid) -> Result<LoginToken, ApiError>`:
  - `POST /connect/token` con `grant_type=password`, `client_id=web`, `scope=api offline_access`, `deviceType=10`, `deviceIdentifier=device_uuid`, `deviceName=firefox`.
- `decrypt_enc_key(enc_key_str, user_symmetric_key)`: descifrado con `sw_crypto` para obtener la `UserSymmetricKey` a partir de la `Key` del perfil.
- Persistencia de `LoginToken` y `UserSymmetricKey` en `sw-config` cifrados con el PIN.

**Criterios de aceptación:**
- Mock server simulando prelogin y login exitoso.
- Verificación de derivación del master password hash (1 iteración PBKDF2).
- Descifrado de la clave del perfil.

**Depende de:** SW-030, SW-011, SW-003 · **Estado:** Hecho (2026-10-25)

---

### [SW-032] Sync completo + caché en disco

**Historia:** Como usuario, quiero sincronizar mi bóveda y conservarla en caché local con permisos restringidos, permitiendo operación rápida y offline.

**Crate:** `sw-vault` y `sw-bitwarden-api`.  
**Diseño técnico:**
- `DoFullSync(client, config, vault) -> Result<(), VaultError>`:
  - `GET /sync` vía `AuthenticatedClient`.
  - Deserialización en `SyncData`.
  - Persistencia en disco en `~/.cache/silverwarden/vault.json` con permisos `0600` (escritura atómica tempfile + rename).
  - Carga de los `EncString` en memoria (sin descifrar masivamente) en `VaultStore` (`HashMap<Uuid, Cipher>`).
- Métodos `load_from_disk()` y `save_to_disk()`.

**Criterios de aceptación:**
- Sync completo contra mock server.
- Verificación de archivo `~/.cache/silverwarden/vault.json` con permisos 0600.
- Carga íntegra de ciphers en memoria.

**Depende de:** SW-030, SW-031, SW-033 · **Estado:** Hecho (2026-10-24)

---

### [SW-036] CRUD de ciphers

**Historia:** Como usuario, quiero consultar, filtrar y gestionar ciphers de mi bóveda, sincronizando modificaciones con el servidor.

**Crate:** `sw-bitwarden-api` y `sw-vault`.  
**Diseño técnico:**
- Operaciones REST vía `fetch_with_auth`:
  - `get_cipher(uuid)`
  - `post_cipher(cipher)`
  - `put_cipher(uuid, cipher)`
  - `delete_cipher(uuid)`
- Filtros locales en `VaultStore`:
  - `get_logins_by_filter(name, username, uri)`: itera sobre los ciphers en memoria, descifrando campos bajo demanda para evaluar coincidencias.

**Criterios de aceptación:**
- Mock server validando ciclo CRUD completo (GET, POST, PUT, DELETE).
- Pruebas unitarias de filtros locales con descifrado bajo demanda.

**Depende de:** SW-032 · **Estado:** Hecho (2026-10-24)

---

### [SW-035] Websocket de notificaciones

**Historia:** Como usuario, quiero recibir notificaciones push en tiempo real, para que mi bóveda se actualice inmediatamente cuando ocurran cambios en otros clientes.

**Crate:** `sw-bitwarden-api`.  
**Diseño técnico:**
- `run_websocket_daemon(client, config, vault)`:
  - Conexión a `wss://<notifications_url>/hub?access_token=<token>`.
  - Handshake inicial: `{"protocol":"messagepack","version":1}` con delimitador de registro `0x1e`.
  - Lectura asíncrona de tramas con `tokio-tungstenite`.
  - Deserialización de payloads MessagePack con `rmp-serde`.
  - Despacho de eventos: `SyncCiphers` $\rightarrow$ full sync, `SyncCipherUpdate` $\rightarrow$ fetch y actualización puntual de cipher.
  - Mecanismo de reconexión con backoff exponencial ante pérdidas de conexión.

**Criterios de aceptación:**
- Mock server websocket emitiendo handshake y evento `SyncCipherUpdate`.
- Actualización reactiva del vault en memoria.
- Tolerancia a desconexiones y reintentos.

**Depende de:** SW-030, SW-032 · **Estado:** Hecho (2026-10-25)

---

### [SW-034] 2FA

**Historia:** Como usuario con doble factor de autenticación configurado, quiero autenticarme mediante TOTP o correo electrónico.

**Crate:** `sw-bitwarden-api`.  
**Diseño técnico:**
- Detección de requerimiento 2FA en respuesta de login (`TwoFactor`).
- Extracción de métodos disponibles (TOTP, Email).
- Soporte para TOTP (`twoFactorProvider = 0`) y Email (`twoFactorProvider = 1`):
  - Solicitud de código y re-envío a `POST /connect/token` con `twoFactorToken` y `twoFactorProvider`.
- FIDO2 (`twoFactorProvider = 4`): stub con `todo!()` y mensaje informativo para versión posterior.

**Criterios de aceptación:**
- Mock server simulando desafío 2FA TOTP con código válido e inválido.
- Manejo claro de errores en códigos expirados/incorrectos.

**Depende de:** SW-033 · **Estado:** Hecho (2026-10-25)

---

## M5 — SSH agent `sw-ssh-agent` (P0 — MVP — OBLIGATORIO)

**Orden de implementación:**
1. **Fase 1:** SW-040 + SW-041 (servidor + list) — base mínima para `ssh-add -L`.
2. **Fase 2:** SW-042 + SW-043 (sign + aprobación) — base para `ssh -T` y `git commit -S`.
3. **Fase 3:** SW-044 + SW-045 (add/remove + acciones GUI) — gestor completo.
4. **Fase 4:** SW-046 (interop) — validación final.

---

### [SW-040] Servidor SSH Agent (con russh)

**Historia:** Como usuario, quiero que silverWarden exponga un servidor SSH Agent estándar usando `russh`, para conectar clientes SSH sin intermediarios.

**Implementación:**
- `VaultAgentServer` que implementa el trait `Agent` de `russh::keys::agent::server`.
- `confirm_request(msg: MessageType) -> bool`: hook que se llama para cada mensaje entrante. Aquí se decide si permitir `RequestIdentities`, `SignRequest`, `AddIdentity`, `RemoveIdentity`, etc.
- `serve(listener, agent)` en socket Unix `~/.silverwarden-ssh-agent.sock` con permisos `0600`.
- Limpieza automática de socket huérfano.

**Criterios de aceptación / Tests:**
- Conexión al socket Unix `~/.silverwarden-ssh-agent.sock`.
- `ssh-add -L` responde (incluso si el vault está vacío).

**Cierre:** pruebas de socket y `ssh-add -L`; evidencia en `03-ejecucion.md`.

**Depende de:** SW-021, SW-032 · **Estado:** Completado

---

### [SW-041] List de claves del vault

**Historia:** Como usuario, quiero ver mis claves SSH almacenadas en el vault listadas por el agente, para saber cuáles están disponibles para autenticación.

**Implementación:**
- `request_identities()`: descifra las claves SSH del vault (bajo demanda) y devuelve `Vec<AgentIdentity>`.
- Cada `AgentIdentity` tiene `PublicKey` + `comment` (el nombre de la clave).
- Si el vault está locked → devolver error o vacío (según paridad con Go).

**Criterios de aceptación / Tests:**
- `ssh-add -L` lista las mismas claves que Go para la misma cuenta.
- Comparar fingerprints (SHA256 y MD5) con Go.

**Cierre:** comparación con agente Go verificada; evidencia en `03-ejecucion.md`.

**Depende de:** SW-040 · **Estado:** Completado

---

### [SW-042] Sign + SignWithFlags

**Historia:** Como usuario, quiero firmar solicitudes SSH y commits Git con mis claves del vault, manteniendo la clave privada protegida.

**Implementación:**
- `sign_request(key, data, flags)`: busca la clave en el vault, descifra la privada bajo demanda en memoria bloqueada, firma.
- Detectar prefijo `SSHSIG` (git) en `data`.
- Algoritmos: `rsa-sha2-256`, `rsa-sha2-512`, default (`ssh-rsa` o ed25519 según tipo).
- Aprobación con `pinentry` + sesión SSH (TTL 60 min).

**Criterios de aceptación / Tests:**
- `ssh -T git@github.com` funciona con clave del vault.
- `git commit -S` firma commits y se verifica con `git log --show-signature`.
- Flags RSA (`rsa-sha2-256`, `rsa-sha2-512`) operan sin regresión.

**Cierre:** criterios pasan con OpenSSH/git reales; evidencia en `03-ejecucion.md`.

**Depende de:** SW-041 · **Estado:** Completado

---

### [SW-043] Aprobación y sesiones SSH

**Historia:** Como usuario, quiero que la primera firma solicite confirmación con contexto claro y que las siguientes dentro de la sesión no vuelvan a pedir confirmación repetitiva.

**Implementación:**
- `confirm()` (o `confirm_request()` en russh): pedir aprobación con `pinentry`.
- Mensaje exacto con contexto: `"<user> on <grandparent>><parent>><process> is requesting git/ssh signage with key <name>"`.
- Sesión SSH: `SystemAuth::GetSSHSession(ctx)` + `CreateSSHSession(ctx)` (ya implementado en M3, SW-023).
- Segunda firma dentro de sesión activa → no pide aprobación.

**Criterios de aceptación / Tests:**
- Primera firma pide aprobación interactiva.
- Segunda firma dentro de la sesión no pide.
- Mensaje de confirmación idéntico a Go.

**Cierre:** criterios pasan; evidencia en `03-ejecucion.md`.

**Depende de:** SW-042, SW-023 · **Estado:** Completado

---

### [SW-044] Add/Remove del protocolo SSH Agent (completo)

**Historia:** Como usuario, quiero añadir y eliminar identidades mediante `ssh-add`, sincronizando los ciphers correspondientes con el servidor Bitwarden.

**Implementación:**
- `add_identity(key, constraints)`: recibe una clave privada, la cifra con la `user_symmetric_key`, crea un Cipher (nota segura con campos custom `ssh-key`, `public-key`, `private-key`) y lo sube al servidor (`POST /ciphers`).
- `remove_identity(key)`: busca el cipher por fingerprint, ejecuta `DELETE /ciphers/{uuid}` al servidor.
- `remove_all_identities()`: borra todas las claves SSH del vault (peligroso, pero implementado según especificación).

**Criterios de aceptación / Tests:**
- `ssh-add ~/.ssh/test_key` → la clave aparece cifrada en el vault local y en el servidor.
- `ssh-add -d` → la clave desaparece del vault y del servidor.
- Sincronización entre dispositivos (validada con mock).

**Cierre:** pruebas funcionales con `ssh-add` y mocks de API; evidencia en `03-ejecucion.md`.

**Depende de:** SW-040, SW-036 · **Estado:** Completado

---

### [SW-045] ImportSSHKey y NewSSHKey (acciones IPC para GUI)

**Historia:** Como usuario, quiero gestionar claves SSH desde la GUI o el CLI mediante acciones IPC dedicadas sin necesidad de manipular ficheros en disco.

**Implementación:**
- `ImportSSHKey`: acción IPC que recibe PEM privado + nombre, cifra y sube al servidor (`POST /ciphers`). Devuelve la clave pública.
- `NewSSHKey`: genera par ed25519, cifra la privada, la sube al servidor y devuelve la clave pública.
- `DeleteSSHKey`: borra por nombre o fingerprint (`DELETE /ciphers/{uuid}`).
- `ListSSHKeys`: devuelve nombre + fingerprint + clave pública (nunca la privada).

**Criterios de aceptación / Tests:**
- Importar clave desde GUI (mock).
- Crear nueva clave ed25519 desde GUI (mock).
- Listar claves públicas y fingerprints.
- Borrar clave.

**Cierre:** tests unitarios y de integración para las 4 acciones IPC; evidencia en `03-ejecucion.md`.

**Depende de:** SW-044, SW-021 · **Estado:** Completado (2026-10-26)

---

### [SW-046] Interop y regresión

**Historia:** Como responsable de calidad, quiero una validación exhaustiva de extremo a extremo con OpenSSH real y comparación con el agente Go para asegurar paridad completa.

**Implementación / Tests:**
- Suite completa con OpenSSH real: `ssh-add`, `ssh-keygen -Y sign`, `ssh-keygen -Y verify`, `git commit -S`.
- Comparación con agente Go.
- Casos límite documentados.

**Criterios de aceptación:**
- Todas las operaciones OpenSSH reales operan con paridad respecto a Go.
- Cero regresiones funcionales ni fugas de memoria/descriptores.
- Evidencia registrada en `docs/03-ejecucion.md` y `docs/04-validacion.md`.

**Cierre:** suite de interop completada y aprobada; evidencia registrada.

**Depende de:** SW-040, SW-041, SW-042, SW-043, SW-044, SW-045 · **Estado:** Completado (2026-10-27)

### Estado de M5

| Historia | Estado |
|---|---|
| SW-040 Servidor SSH Agent | ✅ Hecho |
| SW-041 List de claves | ✅ Hecho |
| SW-042 Sign + SignWithFlags | ✅ Hecho |
| SW-043 Aprobación y sesiones SSH | ✅ Hecho |
| SW-044 Add/Remove protocolo SSH | ✅ Hecho |
| SW-045 Acciones IPC para GUI | ✅ Hecho |
| SW-046 Interop y regresión | ✅ Hecho |

**7 de 7 de M5 completadas. Milestone M5 (SSH Agent) 100% completado y verificado en runtime (2026-11-01).** Ver evidencia en `03-ejecucion.md` §5.7.1 y `04-validacion.md` §9.7.



---

## Post-MVP (P1 / P2 — se detallan cuando se aborden)

Estos milestones **no** forman parte del cierre del MVP. Se listan para no perderlos.

### M6 — Seguridad de sesión y sistema (P1)

---

### [SW-050] PIN + pincache en agente

**Historia:** Como usuario, quiero que el agente mantenga la `config_key` derivada en memoria bloqueada durante una ventana de tiempo deslizante configurable (15 min) para no tener que re-ejecutar Argon2i (2-5s y 2 GiB RAM) repetidamente en cada acción de desbloqueo.

**Implementación / Tests:**
- Componente `PinCache` en `sw-agent` con expiración deslizante automática (TTL por defecto: 900 segundos / 15 min, configurable vía `RuntimeConfig.pin_cache_ttl_secs`).
- Almacenamiento seguro en memoria bloqueada (`MemLockedBuffer` / `SymmetricKey`) con `zeroize` al expirar o resetear. No almacena el PIN en texto plano ni la clave simétrica de usuario.
- Integración en las acciones IPC del agente (`Unlock` con atajo de cache hit, `PinSet`, `PinUpdate`, y métricas en `Status`).
- Purgado inmediato (Zeroize) de la clave al invocar `Lock` o `PinUpdate`.

**Criterios de aceptación:**
- Desbloqueo subsiguiente sin PIN aprovecha el caché válido inmediatamente (`from_cache: true`).
- Al expirar el TTL, se exige el PIN nuevamente.
- `Lock` limpia la clave en caché inmediatamente (`zeroize`).
- Cobertura de tests unitarios ≥85% (96.36% archivo, 91.82% producción pura).

**Depende de:** M5 cerrado · **Estado:** Hecho (2026-11-01)

---

### [SW-051] Biometría polkit (trait `Biometrics`)

**Historia:** Como usuario en Linux, quiero poder desbloquear el vault o autorizar firmas usando biometría/huella digital vía Polkit para mayor comodidad.

**Implementación / Tests:**
- Definir trait `Biometrics` con método `authenticate(&self, reason: &str, ctx: &CallingContext) -> Result<bool, BiometricsError>`.
- Implementación Polkit para Linux sobre D-Bus / `sw-systemauth`.
- Stubs de plataforma para macOS y Windows.
- Fallback automático a diálogo de PIN si la autenticación biométrica falla o no está disponible.

**Criterios de aceptación:**
- Autenticación Polkit exitosa desbloquea el vault.
- Si el usuario cancela o no hay lector, fallback elegante a PIN.
- Tests con mock del servicio Polkit.
- Cobertura ≥85%.

**Depende de:** SW-050 · **Estado:** Hecho (2026-11-01)

---

### [SW-052] Lock por inactividad

**Historia:** Como usuario, quiero que el vault se bloquee automáticamente si dejo mi equipo desatendido o si entra en suspensión para proteger mis secretos.

**Implementación / Tests:**
- Módulo `MonitorIdle` en el daemon que escucha señales D-Bus de `systemd-logind` (`PrepareForSleep`, `Lock`).
- Temporizador de inactividad que monitorea el tiempo transcurrido desde la última petición IPC.
- Disparo de bloqueo inmediato: purga de claves en memoria, reseteo de `SessionStore` y de `PinCache`.

**Criterios de aceptación:**
- El vault se bloquea automáticamente al suspender o bloquear la sesión de usuario.
- El vault se bloquea tras $N$ minutos de inactividad configurables.
- Tests unitarios con simulación de señales D-Bus.
- Cobertura ≥85%.

**Depende de:** SW-050 · **Estado:** Hecho (2026-11-01)

---

### [SW-053] Notificaciones (portal / D-Bus)

**Historia:** Como usuario, quiero recibir notificaciones de escritorio cuando se firmen solicitudes SSH o se bloquee el vault para estar al tanto de la actividad de seguridad.

**Implementación / Tests:**
- Implementar trait `Notifier` en el crate `sw-notify`.
- Backend XDG Desktop Portal (`org.freedesktop.portal.Notification`) y fallback a D-Bus Notifications (`org.freedesktop.Notifications`).
- Stubs para macOS y Windows.
- Disparo de notificación en operaciones de firma SSH exitosas y eventos de bloqueo del vault.

**Criterios de aceptación:**
- Notificación visible en el entorno de escritorio tras firma exitosa.
- Degradación elegante si no hay servicio de notificaciones activo (sin romper operaciones).
- Tests unitarios con mock del bus de notificaciones.
- Cobertura ≥85%.

**Depende de:** SW-040, SW-050 · **Estado:** Hecho (2026-11-01)

---

### [SW-054] Setup systemd + verificación polkit

**Historia:** Como usuario, quiero que el agente arranque automáticamente como servicio de usuario de systemd para que esté siempre disponible sin intervención manual.

**Implementación / Tests:**
- Archivo de servicio `silverwarden.service` para `systemd --user`.
- Comando CLI `silverwarden setup-systemd` para generar, instalar y habilitar la unidad.
- Validación de permisos del socket Unix y verificación de reglas Polkit sin requerir root.

**Criterios de aceptación:**
- Archivo `silverwarden.service` válido según `systemd-analyze verify`.
- Instalación y arranque exitoso en el entorno de usuario.
- Cobertura de tests del comando de setup CLI y generación de archivos.

**Depende de:** SW-050, SW-051 · **Estado:** Hecho (2026-11-01)

### M7 — GUI Tauri (P1)

### Estado real de M7 (2026-12-04)

| Historia | Estado | Evidencia |
|---|---|---|
| SW-060 Scaffold + Status | ✅ Hecho | `routes/+page.svelte`, `lib/api/agent.ts`, FSM y banner de agente desconectado |
| SW-061 Desbloqueo con PIN | ✅ Hecho | `routes/login/+page.svelte`; `agent.unlock` |
| SW-062 Quickaccess | ✅ Hecho | `routes/vault/+page.svelte` (búsqueda, revelar, copiar) |
| SW-063 Settings | ✅ Hecho | `routes/settings/+page.svelte` (servidor, PIN, sync) |
| SW-064 SSH Keys (M7.5) | 🟡 Parcial | `routes/ssh/+page.svelte`; falta MD5, renombrar y aprobación gráfica |
| SW-065 Login gráfico + 2FA | ✅ Hecho (2026-12-04) | `Request::Login`, handler `sw-agent/handlers/login.rs`, comando Tauri `login`, `/setup` con 2FA y API key; Playwright queda en SW-069 |
| SW-066 Aprobación SSH gráfica | ❌ Pendiente | `sw-vault-agent/src/approval.rs` usa pinentry |
| SW-067 Biometría en GUI | ❌ Pendiente | `hasBiometrics` fijo en `false` |
| SW-068 SSH MD5 + renombrar | ❌ Pendiente | `SshKeySummary` solo trae SHA256 |
| SW-069 Cierre E2E de M7 | ❌ Pendiente | Falta matriz E2E de login/2FA/aprobación |

**Lectura:** M7 está ~90 % implementado. El único bloqueo funcional para cerrar el MVP es la aprobación SSH gráfica (SW-066); SW-069 completa el E2E.

---

### reglas de diseño
- estados de carga. un esqueleto en lugar de espacios vacios o spinner para todo
- diseño responsive: que la app se adapte a difeentes tamaños, no limitrse a encoger la version desktop
- jerarqui visual: evita elementos que compitan por la atencion. destaca la accion principal y que la interfaz sea facil de escanear
- siempre definir tipografias, espaciados, bordes y sombras que mantengan la consitencia en toda la app
- consistencia entre componentes: botones, cards, campos, modales, etc. con el mismo lenguaje vsual, incluso en el dark mode
- accesibilidad: imagenes con textos alternativos, botones accesibles y contraste que permita leer el contenido.
- estados de lainterfaz: definimos que ocurre cuando no hya datos o falla o cuando una accion no se completa. no solo el happy path sino los edge cases
- estados de interaccion: botones, enlaces, inputs, toast, menus, etc. necesitan hover, focus, active y diabled cuando correspondan


### [SW-060] Scaffold Tauri v2 + Svelte 5 + TS

**Historia:** Como desarrollador, quiero la estructura base de Tauri v2 con Svelte 5 y TypeScript en `crates/sw-gui`, configurada para comunicarse vía IPC con el agente `sw-agent`.

**Implementación / Tests:**
- Configuración de `tauri.conf.json` y permisos mínimos requeridos.
- Setup de frontend con Svelte 5, Vite y TypeScript.
- Comandos Tauri invocando el socket Unix del daemon (`Status`, `Lock`, etc.).
- Detección de agente ausente con mensaje guiado: *"El agente no está disponible. Ejecuta `silverwarden agent start`"*.

**Criterios de aceptación:**
- La aplicación compila e inicializa la ventana principal mostrando el estado en tiempo real del agente (bloqueado/desbloqueado/desconectado).
- Tests E2E básicos de ciclo de vida de ventana.

**Estado real (2026-12-04):** ✅ Hecho. `routes/+page.svelte` muestra el estado del agente; `lib/api/agent.ts` centraliza `getStatus`; la FSM vive en `lib/state/`; `routes/login/+page.svelte` muestra el banner de agente desconectado.

**Depende de:** M5 cerrado · **Estado:** Hecho (2026-12-04)

---

### [SW-061] Desbloqueo con PIN en la GUI

**Historia:** Como usuario, quiero desbloquear la bóveda con mi PIN desde la interfaz gráfica, con estados claros de progreso y error.

**Implementación / Tests:**
- Formulario Svelte de desbloqueo con PIN y fases de progreso.
- Comunicación con el agente mediante `Unlock` y `PinSet` (ya existen).
- Manejo visual de PIN erróneo, agente desconectado y bóveda ya desbloqueada.
- La parte de login contra el servidor y 2FA se separa en **SW-065**.

**Criterios de aceptación:**
- Desbloqueo por PIN valida en memoria y actualiza la UI a `/vault`.
- PIN incorrecto muestra error accionable sin bloquear la interfaz.
- Agente desconectado muestra el banner y permite reintentar.

**Estado real (2026-12-04):** ✅ Hecho. `crates/sw-gui/src/routes/login/+page.svelte`; `agent.unlock` en `crates/sw-gui/src/lib/api/agent.ts`; tests Vitest de la FSM.

**Depende de:** SW-060 · **Estado:** Hecho (2026-12-04)

---

### [SW-062] Vista Quickaccess y búsqueda de logins

**Historia:** Como usuario, quiero una vista rápida para buscar, filtrar y copiar credenciales de mis accesos guardados.

**Implementación / Tests:**
- Componente de lista reactiva con filtrado en tiempo real por subcadena en nombre y usuario.
- Atajos de teclado para copiar usuario/contraseña al portapapeles con limpieza automática a los 30 segundos.
- Acciones IPC consumidas: `ListLogins` y `GetLogin`.

**Criterios de aceptación:**
- Búsqueda instantánea fluida sin degradación de rendimiento.
- Copia segura al portapapeles con borrado automático tras el temporizador.
- La contraseña nunca se muestra en claro a menos que el usuario presione el botón explícito de revelar.

**Estado real (2026-12-04):** ✅ Hecho. `crates/sw-gui/src/routes/vault/+page.svelte` (búsqueda reactiva, revelar y copiar); `copy_to_clipboard` en `crates/sw-gui/src-tauri/src/lib.rs` borra el portapapeles a los 25 s si no cambió.

**Depende de:** SW-061 · **Estado:** Hecho (2026-12-04)

---

### [SW-063] Vista de configuración (Settings)

**Historia:** Como usuario, quiero consultar y ajustar mis preferencias, endpoints de servidor, timeouts de sesión y ver el estado de sincronización.

**Implementación / Tests:**
- Panel de configuración con pestañas: Servidor (URLs, certificados autofirmados), Seguridad (timeouts de lock por inactividad, cambio de PIN) y Sincronización.
- Botón de sincronización manual (`Sync`).
- Persistencia vía IPC (`GetConfig`, `SetConfig`).

**Criterios de aceptación:**
- Muestra URLs activas y estado de sesión sin fugar secretos.
- Permite forzar sincronización manual y reporta cantidad de elementos sincronizados.

**Estado real (2026-12-04):** ✅ Hecho. `crates/sw-gui/src/routes/settings/+page.svelte` (servidor y cambio de PIN); sync en `routes/+layout.svelte` y `routes/vault/+page.svelte` vía `vaultState.sync()`.

**Depende de:** SW-061 · **Estado:** Hecho (2026-12-04)

---

### [SW-064] Diálogos de aprobación, pinentry y gestión de claves SSH (M7.5)

**Historia:** Como usuario, quiero diálogos gráficos para autorizar solicitudes de firma SSH y una vista dedicada para gestionar mis claves SSH (listar, ver claves públicas e importar).

**Implementación / Tests:**
- Ventana modal emergente de confirmación de firma SSH mostrando el contexto de llamada (`CallingContext`: usuario, proceso y ancestros).
- Vista dedicada "SSH Keys" (M7.5): lista identidades mediante `ListSSHKeys`, muestra fingerprints (SHA256 y MD5) y clave pública, e incluye diálogo de importación (`ImportSSHKey`).
- **Regla estricta:** La clave privada jamás se expone ni se transfiere a la GUI en texto claro.

**Criterios de aceptación:**
- Diálogo modal de confirmación intercepta peticiones de firma SSH de forma segura.
- Vista de claves SSH lista correctamente los elementos del vault con fingerprints idénticos a OpenSSH.
- Cero fugas de claves privadas hacia el frontend web.

**Estado real (2026-12-04):** 🟡 Parcial. `crates/sw-gui/src/routes/ssh/+page.svelte` lista, crea, importa, borra y copia claves con fingerprint SHA256; la clave privada nunca llega a la GUI. Faltan MD5 y renombrar (**SW-068**) y el modal de aprobación (**SW-066**).

**Depende de:** SW-062, SW-045 · **Estado:** Parcial (2026-12-04)

---

### [SW-065] Login gráfico contra Bitwarden/Vaultwarden + 2FA

**Historia:** Como usuario de la GUI, quiero iniciar sesión con mi email, contraseña maestra, servidor y segundo factor desde la aplicación, para no tener que usar la terminal antes de desbloquear la bóveda.

**Contexto real (2026-12-04):**
- `crates/sw-gui/src/routes/setup/+page.svelte` es un placeholder que pide ejecutar `silverwarden login` en la terminal.
- No existe comando Tauri `login` ni método `agent.login(...)`.
- `crates/sw-cli/src/commands/login.rs` ya implementa el flujo completo (password/API key, `TwoFactorRequired`, TOTP/email) y `Request::SetSession` (alias `Login`) inyecta la sesión en el agente.
- `crates/sw-ipc/src/lib.rs` solo tiene `SetSession`, que recibe un token ya obtenido; no hace el login HTTP.

**Implementación / Tests:**
- **Spec de implementación:** `docs/hu/SW-065-login-grafico.md` (contrato IPC, handler, PIN, UI, tests y criterios).
- Añadir `Request::Login` a `crates/sw-ipc/src/lib.rs` con `email`, `password`, `server`, `apikey`, `client_id`, `client_secret`, `two_factor_provider` y `two_factor_code`, o extraer el login de `sw-cli` a una función reutilizable de `sw-client`/`sw-bitwarden-api`.
- Handler en `crates/sw-agent/src/handlers/session.rs`: ejecutar login, completar 2FA y persistir token/claves en `ConfigFile`; devolver `LoginResult` (estado + `two_factor_required`).
- DTOs tipados con `ts-rs` (`LoginRequest`, `LoginResult`, `TwoFactorChallenge`) y regenerar `crates/sw-gui/src/lib/types/generated/`.
- Comando Tauri `login` en `crates/sw-gui/src-tauri/src/lib.rs` y método `agent.login(...)` en `crates/sw-gui/src/lib/api/agent.ts`.
- UI en `routes/setup/+page.svelte` y `routes/login/+page.svelte`: email, contraseña, servidor, selector TOTP/email, código, errores 401/429/2FA, guardado de `api_url` y transición a `locked`/`unlocked`.
- Tests: unitarios de DTO/handler con `wiremock`; integración CLI/agente; Playwright de login feliz, 2FA y error.

**Criterios de aceptación:**
- Login con contraseña y con API key funciona desde la GUI.
- 2FA TOTP y email se completan desde la GUI sin terminal.
- Errores 401/429/2FA se muestran de forma accionable.
- `Status` refleja `logged_in` tras el login y la GUI navega a `/vault`.
- `cargo test`, `clippy`, `fmt`, `check-generated-types.sh` y Playwright en verde.

**Depende de:** SW-061 · **Estado:** Hecho (2026-12-04) · **Prioridad:** P1 (cierra MVP)

**Implementación entregada (2026-12-04):**
- `Request::Login(LoginRequest)` + `LoginResult` en `sw-ipc`; alias `"Login"` eliminado de `SetSession`; variante de `ResponseData` antes de `Ack`.
- `crates/sw-agent/src/handlers/login.rs`: password/API key, TOTP/email, reenvío de código, persistencia cifrada con PIN y `AgentError::RateLimit`.
- `sw-client`: `AgentClient::login()` y `ClientError::RateLimit`; `sw-cli` mapea el nuevo error.
- Comando Tauri `login`, método `agent.login()` y formularios `/setup` (credenciales → 2FA, PIN, API key) y `/login` (`needs_setup`/`logged_out` → CTA a `/setup`).
- Tests: contrato IPC, `Debug` redactado, round-trip, 12 tests de handler con `wiremock` (incluye reinicio + `Unlock`), cliente y Vitest del gateway.
- Pendiente para SW-069: Playwright E2E con Vaultwarden en Docker.

---

### [SW-066] Aprobación SSH gráfica con `CallingContext` (M7.6)

**Historia:** Como usuario, quiero aprobar o denegar solicitudes de firma SSH desde un modal de la GUI, viendo qué proceso las origina, para no depender de pinentry en la terminal.

**Contexto real (2026-12-04):**
- `crates/sw-vault-agent/src/approval.rs` define `ApprovalProvider` y `DefaultApprovalProvider` (pinentry CLI).
- `crates/sw-ssh-agent/src/lib.rs` llama a `get_approval` para firmar, añadir y borrar claves.
- La GUI tiene `crates/sw-gui/src/lib/components/ui/Modal.svelte`, pero no está conectada al agente.

**Implementación / Tests:**
- Nuevo `ApprovalProvider` que emita un evento Tauri (`ssh-approval-request`) con título, descripción y `CallingContext` (usuario, PID, proceso y ancestros), y espere respuesta con timeout.
- Registrar el provider en `VaultAgentServer`/`sw-agent` cuando la GUI esté disponible; fallback a pinentry si no lo está.
- Modal con botones Aprobar/Denegar, foco accesible y cierre seguro (timeout = denegar).
- Tests: `MockApprovalProvider`, timeout, denegación y flujo de integración con `sw-ssh-agent`.

**Criterios de aceptación:**
- Una firma SSH queda bloqueada hasta que el usuario aprueba o deniega en la GUI.
- El modal muestra el `CallingContext` real.
- Sin GUI, se mantiene el comportamiento actual con pinentry.
- Cero claves privadas en el frontend.

**Depende de:** SW-064, SW-045 · **Estado:** Pendiente · **Prioridad:** P1 (cierra MVP)

---

### [SW-067] Biometría en la GUI (M7.2c)

**Historia:** Como usuario de escritorio, quiero desbloquear la bóveda con huella/TouchID desde la GUI cuando el sistema lo soporte.

**Contexto real (2026-12-04):**
- `crates/sw-gui/src/routes/login/+page.svelte` declara `hasBiometrics = false` y nunca lo activa; el botón no aparece.
- `sw-systemauth::PolkitBiometrics` existe y `sw-agent` ya inyecta `Biometrics`.

**Implementación / Tests:**
- Exponer una operación IPC/comando Tauri `BiometricUnlock` (o `Unlock { method: "biometric" }`) que invoque `Biometrics::authenticate`.
- Exponer disponibilidad (`has_biometrics`) en `AgentStatus` o comando dedicado.
- Activar el botón en `routes/login/+page.svelte`; manejar cancelación/fallo con fallback a PIN.
- Tests con `MockBiometrics` y test de fallback.

**Criterios de aceptación:**
- El botón solo aparece si hay biometría disponible.
- Éxito desbloquea; cancelación/fallo no bloquea y ofrece PIN.
- No se envía ningún secreto a la GUI.

**Depende de:** SW-061 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-068] SSH: fingerprint MD5 y renombrar claves (M7.5b)

**Historia:** Como usuario, quiero ver el fingerprint MD5 además del SHA256 y renombrar claves SSH desde la GUI.

**Contexto real (2026-12-04):**
- `SshKeySummary` (`crates/sw-ipc/src/dto.rs`) solo trae `fingerprint` (SHA256).
- `crates/sw-gui/src/routes/ssh/+page.svelte` muestra solo SHA256.
- No existe operación de renombrado.

**Implementación / Tests:**
- Añadir `fingerprint_md5` a `SshKeySummary` (calcularlo en el agente con `ssh-key`).
- Añadir `RenameSshKey { id, name }` a `sw-ipc` y al handler de `sw-agent`.
- UI: mostrar ambos fingerprints y diálogo de renombrado.
- Tests: MD5 contra `ssh-keygen -l -E md5`; test de rename.

**Criterios de aceptación:**
- El MD5 coincide con OpenSSH.
- Renombrar actualiza el vault y la lista.
- Nunca se expone la clave privada.

**Depende de:** SW-064 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-069] Cierre de M7: E2E y matriz de estados

**Historia:** Como responsable de calidad, quiero una verificación E2E de M7 que cubra login, 2FA, desbloqueo, bóveda, SSH, settings y aprobación.

**Implementación / Tests:**
- Playwright: login feliz, 2FA TOTP/email, PIN incorrecto, agente desconectado, bóveda bloqueada, copia con autoborrado, SSH list/import/rename, settings y aprobación SSH.
- Matriz de estados de UI por ruta (loading/empty/error/disconnected/success).
- Evidencia en `docs/04-validacion.md`.

**Criterios de aceptación:**
- Todos los flujos críticos cubiertos y verdes en el job `gui`.
- Sin regresiones de accesibilidad ni CSP.

**Depende de:** SW-065, SW-066, SW-067, SW-068 · **Estado:** Pendiente · **Prioridad:** P1

### M8 — Autotipo + TOTP UI (P2)

**Estado real (2026-12-04):** TOTP existe en la API (`complete_totp`) y en el CLI, pero la GUI muestra el secreto en lugar del código. `sw-autotype` es un stub de 11 líneas. **0 de 3 HUs cerradas.**

---

### [SW-070] TOTP: generación de códigos y corrección del secreto en la GUI

**Historia:** Como usuario, quiero ver el código TOTP de 6 dígitos y su cuenta atrás, no el secreto, para usarlo en el login de dos factores.

**Contexto real (2026-12-04):**
- `crates/sw-bitwarden-api/src/twofactor.rs` ya implementa `complete_totp` y el flujo de login 2FA.
- `crates/sw-cli/src/commands/login.rs` ya soporta TOTP/email en el login.
- `crates/sw-vault/src/decrypt.rs` descifra `login.totp` (el **secreto**) y `crates/sw-gui/src/routes/vault/+page.svelte` lo muestra como “Código TOTP (2FA)” y permite copiarlo: es un bug de seguridad/UX.

**Implementación / Tests:**
- Añadir `totp-rs` (o implementar RFC 6238 con HMAC-SHA1) en `sw-vault`/`sw-agent`.
- Calcular el código en el agente y exponer `totp_code` + `totp_remaining_secs` en `LoginDetail`; **nunca** el secreto.
- UI: código, cuenta atrás y botón copiar; eliminar la exposición del secreto.
- CLI: `silverwarden totp <name>`.
- Tests: vectores RFC 6238, ventana de 30 s, verificación de que el secreto no se serializa.

**Criterios de aceptación:**
- El código cambia cada 30 s y coincide con una app autenticadora.
- El secreto TOTP no se muestra ni se copia desde la GUI ni desde el CLI.
- Tests unitarios y E2E en verde.

**Depende de:** SW-062 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-071] Autotipo X11 (`x11rb`/XTest)

**Historia:** Como usuario de X11, quiero que SilverWarden escriba usuario/contraseña en la ventana activa para no copiar y pegar manualmente.

**Contexto real (2026-12-04):** `crates/sw-autotype/src/lib.rs` solo define `Autotyper` y `AutotypeError` (11 líneas). No hay dependencia `x11rb`.

**Implementación / Tests:**
- Implementar `X11Autotyper` con `x11rb`/XTest: detectar la ventana activa, escribir texto y restaurar el foco.
- Fallback a portapapeles si no hay X11.
- Comando CLI/IPC `autotype <login>` con confirmación explícita.
- Tests con Xvfb y test de fallback.

**Criterios de aceptación:**
- Escribe en la ventana activa de X11.
- No escribe en ventanas no autorizadas.
- Fallback seguro y tests documentados.

**Depende de:** SW-062 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-072] Autotipo Wayland vía libportal

**Historia:** Como usuario de Wayland, quiero autotipo mediante el portal RemoteDesktop.

**Contexto real (2026-12-04):** no hay dependencia `ashpd`/libportal ni implementación.

**Implementación / Tests:**
- `ashpd` RemoteDesktop / libportal: solicitar permiso, escribir texto y liberar la sesión.
- Detección de Wayland y fallback a portapapeles.
- Tests unitarios de la capa de abstracción y pruebas manuales en GNOME/KDE Wayland (el portal requiere sesión gráfica).

**Criterios de aceptación:**
- Funciona en GNOME/KDE Wayland con portal.
- Permiso denegado → fallback sin bloquear.
- Documentar limitaciones del portal.

**Depende de:** SW-071 · **Estado:** Pendiente · **Prioridad:** P2

---

### M9 — Browser biometrics (P2)

**Estado real (2026-12-04):** `crates/sw-browserbiometrics/src/lib.rs` es un stub de 7 líneas. **0 de 3 HUs cerradas.** Riesgo alto por el contrato no documentado de Bitwarden.

---

### [SW-080] Bridge native-messaging para biometría del navegador

**Historia:** Como usuario, quiero que la extensión de Bitwarden pueda pedir biometría/aprobación a SilverWarden sin exponer secretos.

**Contexto real (2026-12-04):** `crates/sw-browserbiometrics/src/lib.rs` solo define `BrowserBiometricsError`.

**Implementación / Tests:**
- Host nativo (binario) que hable native-messaging: JSON con longitud prefijada por stdio.
- Manifiestos para Chrome/Chromium/Firefox/Brave con allowlist de IDs de extensión.
- Puente al socket del agente; solo operaciones de biometría/aprobación, nunca lectura de secretos.
- Validación de origen/ID y límite de tamaño de mensaje.
- Tests de framing, allowlist y errores.

**Criterios de aceptación:**
- La extensión obtiene una respuesta de aprobación/biometría.
- Un ID no permitido se rechaza.
- No se filtran secretos.
- Contrato documentado en `docs/`.

**Depende de:** SW-067 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-081] Instalación y detección de navegadores

**Historia:** Como usuario, quiero que SilverWarden detecte e instale el host nativo en mis navegadores.

**Implementación / Tests:**
- Detectar Chrome/Chromium/Firefox/Brave y las rutas de manifiestos por SO.
- Comando `silverwarden browser install/uninstall/status`.
- Copiar el manifiesto y registrar el host de forma idempotente.
- Tests con directorios temporales (sin tocar el `$HOME` real).

**Criterios de aceptación:**
- Detecta navegadores instalados.
- Instala/desinstala sin tocar configuraciones ajenas.
- `status` informa qué navegadores tienen el host.

**Depende de:** SW-080 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-082] E2E con extensión Bitwarden en Chrome

**Historia:** Como responsable de calidad, quiero validar el flujo completo con la extensión real de Bitwarden.

**Implementación / Tests:**
- Cargar la extensión en Chrome (`--load-extension`).
- Flujo: login → biometría → aprobación.
- Documentar el contrato observado y los límites.

**Criterios de aceptación:**
- E2E reproducible en CI o, si Chrome no es headless-compatible, procedimiento manual documentado.
- Contrato de native messaging documentado.

**Depende de:** SW-080, SW-081 · **Estado:** Pendiente · **Prioridad:** P2

---

### M10 — Portabilidad y empaquetado (P2)

**Estado real (2026-12-04):** el transporte es Unix-only (`tokio::net::UnixStream`/`UnixListener`), `sw-systemauth` es Linux (polkit/logind, `SO_PEERCRED`), no hay tags ni workflow de release. SW-094, SW-096 y SW-097 ya están hechos.

---

### [SW-090] Soporte macOS: TouchID, sockets, notificaciones y `.dmg`

**Historia:** Como usuario de macOS, quiero una build funcional con TouchID y notificaciones.

**Contexto real (2026-12-04):**
- `crates/sw-systemauth/src/biometrics.rs` implementa solo Polkit (Linux).
- `crates/sw-systemauth/src/process.rs` usa `SO_PEERCRED` (Linux).
- `crates/sw-crypto/src/mem.rs` usa `mlock`/`MADV_DONTDUMP` con `cfg(target_os = "linux")`.
- No hay CI macOS.

**Implementación / Tests:**
- `Biometrics` con LocalAuthentication (TouchID) y fallback a contraseña/PIN.
- `CallingContext` con `LOCAL_PEERCRED`/`getpeereid`.
- Notificaciones (`osascript` o `UNUserNotificationCenter`).
- Tauri bundle `.dmg`, firma y notarización.
- CI `macos-latest` para `cargo test`/`clippy`.

**Criterios de aceptación:**
- `cargo test` y `clippy` verdes en macOS.
- TouchID desbloquea; el fallback funciona.
- `.dmg` instalable y firmado.

**Depende de:** SW-067 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-091] Soporte Windows: named pipes, Windows Hello y CI

**Historia:** Como usuario de Windows, quiero una build funcional de SilverWarden.

**Contexto real (2026-12-04):**
- Todo el transporte es `tokio::net::UnixStream`/`UnixListener` (`sw-agent`, `sw-client`).
- No hay `cfg(target_os = "windows")` en el código de producción.
- No hay CI Windows.

**Implementación / Tests:**
- Abstraer un `Transport` (Unix socket / named pipe) en `sw-ipc`/`sw-client`/`sw-agent`.
- `CallingContext` con token de proceso / `GetNamedPipeClientProcessId`.
- Windows Hello (crate `windows`/`webauthn`) o fallback PIN.
- Notificaciones y CI `windows-latest`.

**Criterios de aceptación:**
- Agente y CLI se comunican por named pipe.
- Tests verdes en Windows.
- Sin regresión en Linux.

**Depende de:** SW-080 (contrato de transporte) · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-092] Publicación en crates.io

**Historia:** Como consumidor, quiero usar las librerías del núcleo desde crates.io.

**Contexto real (2026-12-04):** `Cargo.toml` tiene la metadata del workspace, pero faltan `description`, `keywords`, `categories` y `readme` por crate; no hay `publish = false` en binarios/GUI; no hay tags.

**Implementación / Tests:**
- Metadatos por crate; `publish = false` en `sw-cli`, `sw-gui`, `sw-agent` (binario) y `fuzz`.
- `cargo publish --dry-run` por crate en orden de dependencias.
- Documentar la política de versionado.

**Criterios de aceptación:**
- `cargo publish --dry-run` pasa para las libs publicables.
- Los binarios no se publican.
- README de cada crate con ejemplo mínimo.

**Depende de:** SW-095 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-093] Flatpak

**Historia:** Como usuario Linux, quiero instalar SilverWarden como Flatpak.

**Implementación / Tests:**
- Manifiesto Flatpak (runtime GNOME/KDE, `cargo vendor`, Tauri).
- `.desktop`, AppStream metainfo, iconos y permisos mínimos (socket, notificaciones, polkit).
- Build reproducible y prueba de instalación.

**Criterios de aceptación:**
- `flatpak-builder` genera el bundle.
- La app arranca y conecta al agente.
- Permisos documentados.

**Depende de:** SW-095 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-094] Migración a repo propio `silverWarden-rs`

**Historia:** Como mantenedor, quiero que el proyecto viva en su repositorio propio.

**Estado real (2026-12-04):** ✅ Hecho. El remoto es `github.com/d-ariza/SilverWarden-RS`.

**Depende de:** — · **Estado:** Hecho (2026-12-04)

---

### [SW-095] Proceso de release

**Historia:** Como mantenedor, quiero publicar versiones de forma reproducible.

**Contexto real (2026-12-04):** solo existe `.github/workflows/ci.yml`; no hay tags ni workflow de release.

**Implementación / Tests:**
- Workflow `release.yml` con matriz Linux/macOS/Windows.
- Tags `vX.Y.Z`, changelog y artefactos (`deb`/AppImage/`rpm`/`.dmg`/`.msi`), checksums.
- Firma y notas de release.

**Criterios de aceptación:**
- Un tag genera artefactos y una release en GitHub.
- Checksums y notas presentes.
- El binario descargado arranca en una máquina limpia.

**Depende de:** SW-090, SW-091 · **Estado:** Pendiente · **Prioridad:** P2

---

### [SW-096] Documento de lecciones aprendidas y patrones de seguridad

**Historia:** Como mantenedor, quiero documentar los patrones de seguridad y la metodología para futuros proyectos.

**Criterios de cierre:** Documento creado, revisado y commiteado.

**Depende de:** M1–M4 · **Estado:** Hecho (2026-10-24) — ver `docs/lecciones-aprendidas.md`.

---

### [SW-097] Checklist de seguridad para futuros proyectos

**Historia:** Como mantenedor, quiero un checklist de seguridad reutilizable.

**Criterios de cierre:** Checklist visible y referenciado.

**Depende de:** SW-096 · **Estado:** Hecho (2026-10-24) — incluido en `docs/lecciones-aprendidas.md`.

---

## Orden de ejecución para el developer

> Orden canónico y dependencias: `docs/backlog.yaml`. Resumen por sprint:

Sprint 1 — cerrar el MVP (M7):

1. ~~**SW-065** Login gráfico + 2FA~~ — ✅ Hecho (2026-12-04).
2. **SW-066** Aprobación SSH gráfica — *único bloqueo del MVP*.
3. **SW-067** Biometría en GUI · **SW-068** SSH MD5 + renombrar (necesarias para el E2E).
4. **SW-069** E2E de M7 (al cerrar 066/067/068).

Sprint 2 — deuda de M7 y seguridad:

5. **SW-070** TOTP real (quita el secreto de la GUI) — *prioridad de seguridad*.
6. **SW-071** Autotipo X11 → **SW-072** Wayland/libportal.

Sprint 3 — M9 (alto riesgo, contrato de Bitwarden no documentado):

7. **SW-080** Bridge native-messaging → **SW-081** instalación → **SW-082** E2E.

Sprint 4 — M10 (valor primero, plataformas después):

8. **SW-090** macOS · **SW-091** Windows (el más caro: abstracción de transporte IPC).
9. **SW-095** `release.yml` → **SW-092** crates.io · **SW-093** Flatpak.

> Regla para el developer: cada HU se entrega en una rama `feature/SW-NNN-*` contra `develop`, con tests, `clippy`/`fmt` limpios y evidencia en `docs/03-ejecucion.md`. No se marca `Hecho` sin criterios verificados (ver “Reglas de cierre”).

---

## Métricas del backlog

- **Total:** 60 HUs (MVP 46 + post-MVP 14).
- **MVP (M1–M7):** 46 HUs — M1: 7, M2: 4, M3: 6, M4: 7, M5: 7, M6: 5, M7: 10.
  - M1–M6: cerradas.
  - M7: 5 hechas (`SW-060`…`SW-063`, `SW-065`), 1 parcial (`SW-064`), 4 pendientes (`SW-066`…`SW-069`).
- **Post-MVP (M8–M10):** 14 HUs — M8: 3, M9: 3, M10: 8.
  - Hechas: `SW-094`, `SW-096`, `SW-097`.
  - Pendientes: `SW-070`…`SW-072`, `SW-080`…`SW-082`, `SW-090`…`SW-093`, `SW-095`.
- **Resumen de estados:** 44 cerradas (36 `Hecho` + 7 `Completado` + `SW-065`), 1 parcial (`SW-064`), 15 pendientes.
- **Definición de avance:** una historia pasa a `Hecho` solo con evidencia de sus criterios + controles obligatorios del plan.