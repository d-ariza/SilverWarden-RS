# SW-065 — Login gráfico contra Bitwarden/Vaultwarden + 2FA

**Estado:** Implementado (2026-12-04) · **Prioridad:** P1 (cierra el MVP)
**Depende de:** SW-061 · **Bloquea:** SW-069
**Referencias:** ADR-0006 (gateway y FSM), ADR-0002 (`sw-client`), ADR-0003 (taxonomía de errores)

---

## 1. Problema

Hoy la GUI no puede iniciar sesión contra el servidor:

- `crates/sw-gui/src/routes/setup/+page.svelte` es un placeholder que pide ejecutar `silverwarden login` en la terminal.
- No existe comando Tauri `login` ni método `agent.login(...)`.
- `Request::SetSession` (con `#[serde(alias = "Login")]`) solo inyecta una sesión **ya obtenida**; no hace HTTP.
- El flujo completo ya existe en `crates/sw-cli/src/commands/login.rs` (password, API key, `TwoFactorRequired`, TOTP/email) y en `crates/sw-bitwarden-api/src/auth.rs`.

El objetivo es mover ese flujo al agente y exponerlo por IPC tipado, sin duplicar lógica en la GUI y sin que la contraseña maestra salga del proceso del agente más allá del formulario.

---

## 2. Alcance

**Dentro:**

- `Request::Login(LoginRequest)` en `sw-ipc`, con `LoginResult` como respuesta.
- Login con contraseña maestra y con API key.
- 2FA TOTP (proveedor `0`) y email (proveedor `1`), incluido reenvío de código por email.
- Persistencia cifrada de token y `user_symmetric_key` usando el PIN de SilverWarden.
- Comando Tauri `login`, método `agent.login` y formularios de `/setup` y `/login`.
- Tests unitarios, de contrato IPC, de integración con `wiremock` y de tipos TS.

**Fuera (otras HUs):**

- Aprobación SSH gráfica (SW-066).
- Biometría en GUI (SW-067).
- E2E completo de M7 (SW-069).
- Registro/creación de cuenta, recuperación de contraseña, WebAuthn/FIDO2.

---

## 3. Decisiones de diseño

### D1 — El login HTTP vive en el agente, no en el backend Tauri

La GUI es un cliente IPC del agente (ADR-0006). El agente ya depende de `sw-bitwarden-api` y es el único dueño de la sesión. El backend Tauri solo reenvía la petición y mapea errores. Así no se duplica el flujo ni se filtran secretos a la capa web.

### D2 — Una sola petición `Login`, stateless, con reintento 2FA

No se guarda estado pendiente en el agente. El primer `Login` devuelve `two_factor_required: true` + `two_factor_token`; la GUI reintenta el mismo `Login` añadiendo `two_factor_code`, `two_factor_provider` y el token. Esto evita almacenar la contraseña maestra entre peticiones y no añade TTL ni zeroize de estado global.

### D3 — El PIN forma parte del `Login` para persistir la sesión

`ConfigFile::set_token`/`set_user_symmetric_key` cifran con una clave derivada del PIN. Si el login guardara con una clave distinta a la que usará `PinSet`, el token quedaría indescifrable. Por eso:

- Si ya hay PIN (`has_pin`): se valida con `unlock_with_params` o se usa el `pin_cache` válido.
- Si no hay PIN: se reutiliza `handle_pin_set_value` con el PIN nuevo y se cifra con esa clave.
- Si no hay PIN y no se envía uno: se deriva con PIN vacío, igual que el CLI (compatibilidad).

La GUI recomienda siempre un PIN; las sesiones sin PIN creadas por CLI se tratan como `needs_setup` tras reiniciar (limitación conocida, ver §11).

### D4 — Se elimina el alias `"Login"` de `SetSession`

`SetSession` tiene hoy `#[serde(alias = "Login")]`. Al añadir `Request::Login`, el alias colisiona y haría que un login real se interpretara como `SetSession`. Se elimina el alias. Es un cambio de contrato: ningún cliente del repo envía `action: "Login"` esperando `SetSession` (el CLI serializa `SetSession`), pero se documenta en el ADR.

### D5 — `LoginResult` es una variante nueva de `ResponseData`, ordenada antes de `Ack`

`ResponseData` es `#[serde(untagged)]` y ya tiene 11 variantes. Para que `LoginResult` no se confunda con `OperationAck::Status` (que también tiene `status`):

- `two_factor_required: bool` es **obligatorio** (siempre serializado).
- La variante se declara **antes** de `Ack` y `Raw`.
- Se añade un test de round-trip que verifica que un `LoginResult` no se deserializa como `Ack`.

### D6 — Secretos: `Debug` redactado y zeroize

`LoginRequest` contiene contraseña, PIN, `client_secret`, código y token 2FA. `Request` deriva `Debug`, así que `LoginRequest` implementa `Debug` a mano y redacta esos campos. El handler envuelve la contraseña en `zeroize::Zeroizing<String>` y no la registra en logs.

### D7 — El login no sincroniza; la GUI llama a `Sync` después

Mantener el login rápido y separar errores. Tras `logged_in`, la GUI ejecuta `agent.sync()` (ya existe) y luego navega a `/vault`. Si el sync falla, el usuario sigue logueado y puede reintentar desde la vista de bóveda.

### D8 — Errores tipados para 401/429

Se añade `AgentError::RateLimit` (código `rate_limit`) y `ClientError::RateLimit`. `401` se mapea a `Unauthorized` con mensaje genérico; `429` a `RateLimit`; `Auth`/`Status` a `ServerError` **sin** volcar el cuerpo HTTP (puede contener detalles del servidor).

---

## 4. Contrato IPC

### 4.1 Tipos Rust (`crates/sw-ipc/src/dto.rs`)

```rust
/// Petición de login contra Bitwarden/Vaultwarden.
///
/// Contiene la contraseña maestra: `Debug` se implementa a mano y redacta
/// `password`, `pin`, `client_secret`, `two_factor_code` y `two_factor_token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(TS))]
#[cfg_attr(
    feature = "ts",
    ts(export, export_to = "../../sw-gui/src/lib/types/generated/")
)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// URL base del servidor (p. ej. `https://vault.example.com`). Si es `None`,
    /// se usa la configuración actual del agente.
    #[serde(default)]
    pub server: Option<String>,
    /// `true` para autenticar con `client_id` + `client_secret`.
    #[serde(default)]
    pub apikey: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// PIN de SilverWarden para cifrar la sesión persistida.
    /// Obligatorio si ya hay PIN y no hay `pin_cache` válido.
    #[serde(default)]
    pub pin: Option<String>,
    /// `0` = TOTP, `1` = email. Por defecto `0`.
    #[serde(default)]
    pub two_factor_provider: Option<i32>,
    #[serde(default)]
    pub two_factor_code: Option<String>,
    /// Token de desafío devuelto por el primer `Login`.
    #[serde(default)]
    pub two_factor_token: Option<String>,
    /// Pide al agente que envíe un código por email (proveedor 1).
    #[serde(default)]
    pub send_email_code: bool,
    #[serde(default)]
    pub danger_accept_invalid_certs: Option<bool>,
}

/// Resultado de `Request::Login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(TS))]
#[cfg_attr(
    feature = "ts",
    ts(export, export_to = "../../sw-gui/src/lib/types/generated/")
)]
pub struct LoginResult {
    /// `"logged_in"` o `"two_factor_required"`.
    pub status: String,
    #[serde(default)]
    pub user: String,
    /// Siempre serializado para que `ResponseData` (untagged) no lo confunda
    /// con `OperationAck::Status`.
    pub two_factor_required: bool,
    #[serde(default)]
    pub providers: Vec<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_factor_token: Option<String>,
    #[serde(default)]
    pub email_sent: bool,
}
```

`impl Debug for LoginRequest` (redactado):

```rust
impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "<redacted>");
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("apikey", &self.apikey)
            .field("client_id", &redact(&self.client_id))
            .field("client_secret", &redact(&self.client_secret))
            .field("pin", &redact(&self.pin))
            .field("two_factor_provider", &self.two_factor_provider)
            .field("two_factor_code", &redact(&self.two_factor_code))
            .field("two_factor_token", &redact(&self.two_factor_token))
            .field("send_email_code", &self.send_email_code)
            .field("danger_accept_invalid_certs", &self.danger_accept_invalid_certs)
            .finish()
    }
}
```

### 4.2 Enum `Request`

```rust
// ANTES de SetSession
Login(LoginRequest),

// SetSession deja de tener el alias "Login"
SetSession {
    // ... campos actuales sin cambios ...
},
```

`sw-ipc/src/lib.rs` debe reexportar `LoginRequest` y `LoginResult`.

### 4.3 `ResponseData`

```rust
pub enum ResponseData {
    AgentStatus(AgentStatus),
    SyncResult(SyncResult),
    ConfigView(ConfigView),
    PinChangeResult(PinChangeResult),
    LoginResult(LoginResult),   // <-- nueva, antes de Ack
    LoginDetail(LoginDetail),
    // ...
}
```

Añadir `impl From<LoginResult> for ResponseData`.

### 4.4 Ejemplos de cable (JSON)

Login con contraseña, sin 2FA:

```json
{"action":"Login","payload":{"email":"a@b.c","password":"...","server":"https://vault.example.com","pin":"1234"}}
```

```json
{"status":"Ok","data":{"status":"logged_in","user":"a@b.c","two_factor_required":false,"providers":[],"email_sent":false}}
```

2FA requerido:

```json
{"status":"Ok","data":{"status":"two_factor_required","user":"a@b.c","two_factor_required":true,"providers":[0,1],"two_factor_token":"<token>","email_sent":false}}
```

Reenvío de email:

```json
{"action":"Login","payload":{"email":"a@b.c","password":"...","two_factor_token":"<token>","send_email_code":true}}
```

Completar 2FA TOTP:

```json
{"action":"Login","payload":{"email":"a@b.c","password":"...","pin":"1234","two_factor_token":"<token>","two_factor_provider":0,"two_factor_code":"123456"}}
```

---

## 5. Handler del agente

Nuevo fichero `crates/sw-agent/src/handlers/login.rs`, reexportado desde `handlers/mod.rs`.

### 5.1 Firma y flujo

```rust
pub async fn handle_login(
    state: &mut AgentState,
    ctx: &CallingContext,
    req: LoginRequest,
) -> Result<LoginResult, AgentError>
```

Pasos:

1. **Validar** `email` no vacío y `password` no vacío.
2. **Resolver URLs**: si `req.server` viene informado y no vacío, `sw_config::derive_server_urls(server)` y asignar `identity_url`, `api_url`, `notifications_url`. Aplicar `danger_accept_invalid_certs` si viene.
3. **Construir cliente**: `AuthenticatedClient::from_token_with_options(&identity_url, &api_url, Default::default(), insecure)`.
4. **Reenvío de email** (`send_email_code == true`): llamar `client.send_two_factor_email_login(&email, &device_uuid)` y devolver `LoginResult { status: "two_factor_required", two_factor_required: true, providers: vec![1], two_factor_token: req.two_factor_token, email_sent: true, .. }`.
5. **Completar 2FA** si `two_factor_code` viene informado: exigir `two_factor_token`; `client.complete_2fa(&email, &password, token, code, provider, &device_uuid)`.
6. **API key** si `req.apikey`: exigir `client_id` y `client_secret`; `client.login_api_key(cid, csecret, &email, &password, &device_uuid)`.
7. **Password** en caso contrario: `client.login(&email, &password, &device_uuid)`.
8. Si el resultado es `ApiError::TwoFactorRequired { providers, token }`, devolver `LoginResult { status: "two_factor_required", ... }` (no es error).
9. **Validar** la clave simétrica con `sw_crypto::SymmetricKey::from_bytes(&sym_key_bytes)`.
10. **Resolver la clave de configuración** (PIN) — ver §5.2.
11. **Persistir**: `set_token`, `set_user_symmetric_key`; si hay API key, `set_client_id`/`set_client_secret`.
12. **Desbloquear en memoria**: `state.session.is_locked = false`; crear sesiones `SessionType::Pin` y `SessionType::AccessVault` (TTL 3600 s) con `ctx`.
13. **Reutilizar** `handle_set_session_params` con `token`, `encrypted_token`, `encrypted_user_symmetric_key`, `user_symmetric_key` (base64), URLs e insecure. Esto crea el `api_client`, desbloquea `vault_agent` y guarda el config.
14. **Poblar el keyring** con `populate_keyring`.
15. Devolver `LoginResult { status: "logged_in", user: email, two_factor_required: false, .. }`.

### 5.2 Resolución de la clave del PIN

```rust
fn resolve_config_key(
    state: &mut AgentState,
    pin: Option<&str>,
) -> Result<[u8; 32], AgentError> {
    if state.session.has_pin {
        if let Some(pin) = pin.filter(|p| !p.is_empty()) {
            return state
                .services
                .config
                .unlock_with_params(pin, AGENT_KDF_MEMORY_KIB)
                .map_err(|_| AgentError::InvalidPin);
        }
        return state.security.pin_cache.get().ok_or_else(|| {
            AgentError::Validation("Introduce tu PIN para guardar la sesión".into())
        });
    }

    if let Some(pin) = pin.filter(|p| !p.is_empty()) {
        handle_pin_set_value(state, pin)?;
        return state.security.pin_cache.get().ok_or_else(|| {
            AgentError::ServerError("No se pudo cachear la clave del PIN".into())
        });
    }

    sw_config::derive_config_key_with_params(
        "",
        &state.services.config.device_uuid,
        AGENT_KDF_MEMORY_KIB,
    )
    .map_err(|e| AgentError::ServerError(format!("Error derivando clave: {e}")))
}
```

### 5.3 Mapeo de errores

```rust
fn map_api_error(e: sw_bitwarden_api::ApiError) -> AgentError {
    use sw_bitwarden_api::ApiError;
    match e {
        ApiError::InvalidCredentials => AgentError::Unauthorized(
            "Credenciales inválidas. Comprueba el correo y la contraseña maestra.".into(),
        ),
        ApiError::RateLimitExceeded => AgentError::RateLimit,
        ApiError::TwoFactorRequired { .. } => {
            AgentError::Other("2FA requerido sin token de desafío".into())
        }
        ApiError::Auth(_) | ApiError::Status { .. } => AgentError::ServerError(
            "No se pudo iniciar sesión contra el servidor. Revisa la URL y el estado del servidor."
                .into(),
        ),
        other => AgentError::Other(other.to_string()),
    }
}
```

No incluir el cuerpo HTTP en el mensaje que llega a la GUI. El detalle se puede registrar con `tracing::warn!` sin secretos.

### 5.4 Dispatch

En `AgentDaemon::dispatch_request`:

```rust
Request::Login(request) => handle_login(state, ctx, request)
    .await
    .map(ResponseData::from),
```

### 5.5 Errores nuevos

`crates/sw-agent/src/lib.rs`:

```rust
#[error("Demasiados intentos. Espera unos minutos o cambia de red.")]
RateLimit,
```

con `code() == "rate_limit"` y su rama en `PartialEq`.

`crates/sw-client/src/lib.rs`:

```rust
#[error("Demasiados intentos. Espera unos minutos o cambia de red.")]
RateLimit,
```

con su rama en `ClientError::from_agent_error` (`"rate_limit"`).

---

## 6. Cambios por fichero

| Fichero | Cambio |
|---|---|
| `crates/sw-ipc/src/dto.rs` | `LoginRequest`, `LoginResult`, `Debug` redactado, variante en `ResponseData`, `From` |
| `crates/sw-ipc/src/lib.rs` | `Login(LoginRequest)`, quitar `alias = "Login"` de `SetSession`, reexports |
| `crates/sw-ipc/src/tests.rs` | Golden JSON, redacción de `Debug`, round-trip `ResponseData`, export TS |
| `crates/sw-agent/src/handlers/login.rs` | **Nuevo**: `handle_login`, `resolve_config_key`, `map_api_error` |
| `crates/sw-agent/src/handlers/mod.rs` | `pub mod login; pub use login::*;` |
| `crates/sw-agent/src/lib.rs` | `AgentError::RateLimit`, dispatch de `Request::Login` |
| `crates/sw-agent/src/tests.rs` | Tests con `wiremock` (éxito, 2FA, email, API key, 401, 429, PIN) |
| `crates/sw-agent/Cargo.toml` | `zeroize = { workspace = true }` |
| `crates/sw-client/src/lib.rs` | `ClientError::RateLimit`, `login()` de conveniencia, tests |
| `crates/sw-gui/src-tauri/src/lib.rs` | Comando `login`, imports, `generate_handler!` |
| `crates/sw-gui/src/lib/api/agent.ts` | `login(request: LoginRequest): Promise<LoginResult>` |
| `crates/sw-gui/src/routes/setup/+page.svelte` | Formulario real + paso 2FA + PIN + API key |
| `crates/sw-gui/src/routes/login/+page.svelte` | Estados `needs_setup`/`logged_out`, enlace a `/setup` |
| `scripts/check-generated-types.sh` | Añadir `LoginRequest.ts` y `LoginResult.ts` a `EXPECTED_FILES` |
| `docs/03-ejecucion.md` | Evidencia de comandos y salida |
| `docs/04-validacion.md` | Sección de validación de SW-065 |

---

## 7. Tipos TypeScript

```bash
cargo test -p sw-ipc --features ts export
```

Genera `crates/sw-gui/src/lib/types/generated/LoginRequest.ts` y `LoginResult.ts`. El script `check-generated-types.sh` debe incluirlos en `EXPECTED_FILES` o fallará.

`agent.ts`:

```ts
import type { LoginRequest } from '$lib/types/generated/LoginRequest';
import type { LoginResult } from '$lib/types/generated/LoginResult';

login(request: LoginRequest): Promise<LoginResult> {
  return invoke<LoginResult>('login', { request });
},
```

---

## 8. UI

### 8.1 `/setup` — configuración inicial y login

Estados del formulario:

- `credentials`: servidor, email, contraseña maestra, PIN (crear si `!status.has_pin`; ocultar si `status.pin_cached`), toggle API key con `client_id`/`client_secret`.
- `two-factor`: selector TOTP/email, campo de código, botón “Enviar código por email”, botón “Volver”.

Flujo:

1. `agent.login({ email, password, server, pin, apikey, client_id, client_secret })`.
2. Si `two_factor_required` → guardar `two_factor_token` y `providers`, pasar a `two-factor`.
3. Si `logged_in` → `await agent.sync()` (best-effort) → `vaultState.refreshStatus()` → `goto("/vault")`.
4. En 2FA → `agent.login({ ...credentials, two_factor_token, two_factor_provider, two_factor_code })`.
5. “Enviar código por email” → `agent.login({ ...credentials, two_factor_token, send_email_code: true })` y mostrar “Código enviado”.

Estados de UI obligatorios (reglas de diseño M7): loading, error, disabled, vacío, éxito, agente desconectado. Limpiar `password` y `code` al salir o al completar.

### 8.2 `/login` — desbloqueo

- Si `status.state === "needs_setup"` → `goto("/setup")`.
- Si `status.state === "logged_out"` → mensaje “Tu sesión ha caducado” + botón “Iniciar sesión” a `/setup`; no mostrar el formulario de PIN.
- Si `locked` → formulario de PIN actual.
- Si `unlocked`/`syncing` → `goto("/vault")`.

### 8.3 Copy de errores

| Código | Mensaje |
|---|---|
| `invalid_pin` | “El PIN es incorrecto.” |
| `unauthorized` | “Credenciales inválidas. Comprueba el correo y la contraseña maestra.” |
| `rate_limit` | “Demasiados intentos. Espera unos minutos o cambia de red.” |
| `validation` | Mensaje del agente (campo faltante, PIN requerido, etc.) |
| `server_error` | “No se pudo conectar con el servidor. Revisa la URL.” |
| 2FA | “El servidor requiere verificación en dos pasos.” |

---

## 9. Tests

### 9.1 `sw-ipc`

- Golden JSON de `Request::Login` (payload completo) y de `Request::Login` mínimo.
- `LoginRequest` `Debug` no contiene la contraseña, el PIN, el `client_secret`, el código ni el token.
- `ResponseData` round-trip: `LoginResult` se deserializa como `LoginResult`, no como `Ack`.
- `{"action":"Login","payload":{...campos de SetSession...}}` ya **no** se interpreta como `SetSession`.
- `LoginResult` con `two_factor_required` siempre presente.
- Export TS incluye los dos ficheros.

### 9.2 `sw-agent` (wiremock)

| Caso | Resultado esperado |
|---|---|
| Password OK | `logged_in`, `is_locked == false`, `api_client.is_some()`, config con token |
| 2FA requerido | `two_factor_required`, `providers`, `two_factor_token` |
| 2FA TOTP OK | `logged_in` |
| 2FA email: `send_email_code` | `email_sent == true` |
| API key OK | `logged_in` |
| 401 | `Unauthorized` con mensaje genérico |
| 429 | `RateLimit` |
| PIN existente + PIN malo | `InvalidPin` |
| PIN nuevo | `has_pin == true` y sesión persistida |
| PIN existente sin PIN y sin caché | `Validation` |
| Reinicio del agente tras login | `Unlock` con PIN funciona y descifra token |

### 9.3 `sw-client`

- `client.login(req)` envía `Request::Login`.
- `from_agent_error("rate_limit", ...)` → `ClientError::RateLimit`.

### 9.4 GUI

- Vitest: `agent.login` mapea el comando `login` con `{ request }`.
- Playwright (se completa en SW-069): login feliz, 2FA TOTP, 2FA email, 401 y 429 con Vaultwarden en Docker.

### 9.5 Seguridad

- Sin secretos en `Debug`, logs ni `LoginResult`.
- `password` en `Zeroizing<String>`.
- El socket sigue en `0600` y con verificación de peer credentials.
- El cuerpo HTTP de error no se propaga a la GUI.

---

## 10. Criterios de aceptación

1. Desde `/setup` se puede iniciar sesión con email + contraseña + servidor.
2. Si el servidor pide 2FA, se completa TOTP o email desde la GUI, sin terminal.
3. El login con API key funciona desde la GUI.
4. Tras `logged_in`, `AgentStatus` reporta `logged_in: true` y `locked: false`; la GUI navega a `/vault`.
5. La sesión queda cifrada con el PIN y sobrevive a un reinicio del agente (desbloqueo con PIN).
6. 401, 429 y 2FA muestran mensajes accionables.
7. `cargo test --workspace`, `clippy -D warnings`, `fmt --check`, `check-generated-types.sh`, GUI `check`/`test`/`build` en verde.
8. Ningún secreto aparece en logs, `Debug` ni en `LoginResult`.

---

## 11. Riesgos y limitaciones

| Riesgo | Mitigación |
|---|---|
| Ambigüedad de `ResponseData` untagged | `two_factor_required` obligatorio, variante antes de `Ack`, tests de round-trip |
| Token cifrado con clave distinta al PIN | Reutilizar `handle_pin_set_value`/`unlock_with_params`; test de reinicio |
| Token 2FA caducado | Devolver al paso `credentials` con mensaje claro |
| Vaultwarden con certificado autofirmado | Toggle avanzado `danger_accept_invalid_certs` |
| Cambio de contrato al quitar el alias `Login` | Documentar en ADR; ningún cliente del repo lo usa |
| Sesión sin PIN creada por CLI | La GUI exige PIN; tras reinicio se trata como `needs_setup` (limitación conocida) |

---

## 12. Orden de implementación (commits sugeridos)

1. `feat(sw-ipc): add LoginRequest/LoginResult and typed Login action`
2. `feat(sw-agent): implement login handler with 2FA and PIN persistence`
3. `feat(sw-client): add login convenience method and rate-limit error`
4. `feat(sw-gui): add login Tauri command and gateway method`
5. `feat(sw-gui): implement setup and login flows with 2FA`
6. `chore: regenerate TS types and update validation docs`

Cada commit debe dejar `cargo test`, `clippy` y `fmt` en verde. La rama es `feature/SW-065-login-gui` contra `develop`.
