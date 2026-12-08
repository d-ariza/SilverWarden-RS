# ADR-0002 — Fachada de conexión `sw-client` (sin propiedad de rutas ni arranque del agente)

**Fecha:** 2026-12-03
**Estado:** aceptado

## Contexto

En SilverWarden, tanto la CLI (`sw-cli`) como el backend Tauri de la GUI (`crates/sw-gui/src-tauri/src/lib.rs`) se comunican con el daemon `sw-agent` sobre un socket Unix local usando el contrato tipado de `sw-ipc` (`ADR-0001`).

Sin un crate cliente dedicado, cada consumidor tendría que duplicar la apertura de `tokio::net::UnixStream`, la verificación de existencia del socket, el entramado de mensajes (`sw_ipc::write_message`/`read_message`) y la traducción de `Response::Error { code, message }` a errores tipados de cliente. Al mismo tiempo, mezclar la resolución de rutas del sistema (`~/.silverwarden.sock`) o el arranque de procesos del daemon dentro del cliente acoplaría el transporte IPC a `sw-config` y a `sw-agent`, dificultando la inyección de rutas temporales en tests y rompiendo la propiedad única del entrypoint (`ADR-0008`).

## Decisión

1. **Mantener `sw-client` como una fachada ligera y exclusiva de conexión IPC (`crates/sw-client`):**
   - Sus dependencias en `crates/sw-client/Cargo.toml` se limitan a `sw-ipc`, `tokio`, `thiserror`, `serde` y `serde_json` (sin depender de `sw-config`, `sw-agent` ni `sw-vault`).
   - Re-exporta `sw_ipc::{dto, Request, Response, SyncPayload}` para ofrecer un único punto de entrada a los consumidores IPC.

2. **Exponer la API pública tipada en `crates/sw-client/src/lib.rs`:**
   - **`AgentClient`:** recibe la ruta del socket por inyección explícita en `AgentClient::new(socket_path: impl Into<PathBuf>)` y la expone en `socket_path(&self) -> &Path`.
     - `connect(&self) -> Result<AgentConnection, ClientError>`: verifica primero `self.socket_path.exists()` (retornando `ClientError::SocketNotFound(PathBuf)` si no existe) y abre `UnixStream::connect(&self.socket_path)` (mapeando fallos a `ClientError::ConnectionFailed(PathBuf, String)`).
     - `call(&self, request: Request) -> Result<Response, ClientError>`: llamada *single-shot* (conecta, envía y espera respuesta).
     - `call_ok<T: DeserializeOwned>(&self, request: Request) -> Result<T, ClientError>`: envía la petición y deserializa `Response::Ok(ResponseData)` directamente en `T` vía `ResponseData::deserialize_into()`, o convierte `Response::Error` mediante `ClientError::from_agent_error`.
     - Métodos de conveniencia tipados sobre `Request`: `status`, `unlock`, `lock`, `sync`, `sync_data`, `list_logins`, `get_login`, `create_login`, `delete_login`, `list_ssh_keys`, `pin_set` y `pin_update`.
   - **`AgentConnection`:** encapsula una conexión `UnixStream` activa con `send(&mut self, Request)`, `send_ok<T>(&mut self, Request)` e `into_inner(self) -> UnixStream`.
   - **`ClientError`:** unifica errores de transporte (`SocketNotFound`, `ConnectionFailed`, `SendFailed`, `ReceiveFailed`, `Io`) y códigos de error del agente (`from_agent_error`: `locked`, `invalid_pin`, `not_found`, `unauthorized`, `server_error`, `validation`, `io` y fallback `AgentError { code, message }`), más conversiones `From<std::io::Error>` y `From<sw_ipc::IpcError>`.

3. **Separar la fachada de la propiedad de rutas y del alta/arranque del agente:**
   - **Rutas en `sw-config`:** las funciones `default_socket_path`, `socket_path_from_home`, `default_ssh_agent_socket_path` y `ssh_agent_socket_path_next_to` viven en `crates/sw-config/src/paths.rs`. Tanto `sw-cli` (`resolve_socket_path`) como `sw-gui` (`get_agent_client` en `crates/sw-gui/src-tauri/src/lib.rs`) resuelven la ruta desde `sw-config` y la pasan a `AgentClient::new(socket_path)`.
   - **Sin auto-arranque en `sw-client`:** `sw-client` no lanza ni supervisa subprocesos del daemon. Si el agente no está activo, falla explícitamente con `ClientError::SocketNotFound` o `ClientError::ConnectionFailed`. El arranque real del daemon IPC junto al SSH agent pertenece al entrypoint `silverwarden agent start` (`crates/sw-cli/src/commands/agent.rs`, `ADR-0008`).

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Duplicar la lógica de `UnixStream` + `sw-ipc` en `sw-cli` y `sw-gui` | Un crate menos en el workspace | Duplica framing, manejo de `SocketNotFound`/desconexión y traducción de errores del agente | Riesgo de divergencia entre CLI y GUI |
| Poner `default_socket_path` y auto-arranque (`spawn`) dentro de `sw-client` | Consumidores no resuelven rutas ni verifican si el daemon corre | Acoplaría `sw-client` a `sw-config` y a un binario externo del daemon; ocultaría efectos secundarios de procesos en llamadas de red y rompería la composición única de `VaultAgentServer` (`ADR-0007`, `ADR-0008`) | Viola separación de responsabilidades y dificulta tests aislados |
| `sw-client` como fachada pura de conexión con ruta inyectada y sin auto-spawn | API mínima, reutilizable por CLI y GUI, 100 % inyectable en tests con `UnixListener` temporal y sin acoplamiento a `sw-config`/`sw-agent` | Cada consumidor debe resolver e inyectar `socket_path` y presentar el error cuando el daemon está detenido | Elegida |

## Consecuencias

**Positivas:**
- `sw-cli` (`crates/sw-cli/src/commands/*.rs`) y `sw-gui` (`crates/sw-gui/src-tauri/src/lib.rs`) comparten exactamente la misma capa de transporte IPC y mapeo de `ClientError`.
- `sw-client` se prueba en aislamiento total con sockets temporales (`tempfile` + `UnixListener`), sin leer `$HOME` ni depender de un daemon real.
- Se mantiene un grafo de dependencias acíclico y limpio: `sw-agent` (servidor) no depende de `sw-client` (cliente), y `sw-client` solo depende de `sw-ipc`.

**Negativas:**
- Los consumidores deben resolver la ruta del socket vía `sw-config` (o flag `--socket` en CLI) antes de construir `AgentClient`.
- No existe arranque implícito bajo demanda: ante `ClientError::SocketNotFound` o `ClientError::ConnectionFailed`, el usuario o el gestor de servicios debe iniciar `silverwarden agent start`.

**Observación sobre `serde_json::Value`:**
- El código de producción de `crates/sw-client/src/lib.rs` (líneas 1–230) no usa `serde_json::Value`; toda su API pública opera con `Request`, `Response`, `SyncPayload` y `T: DeserializeOwned`. La única referencia a `serde_json::Value` en `crates/sw-client/src/lib.rs` está dentro de `#[cfg(test)] mod tests` (línea 335, `test_client_typed_convenience_methods`).

## Verificación

```bash
cargo test -p sw-client
grep -rn "serde_json::Value" crates/sw-client/src
rg -n "AgentClient::new" crates/sw-cli/src crates/sw-gui/src-tauri/src
```

Resultados verificados (2026-12-03):
- `cargo test -p sw-client`: `18 passed; 0 failed` (cubre conexión, errores de transporte, `from_agent_error`, `call`, `call_ok`, `send`, `send_ok`, `into_inner` y métodos de conveniencia).
- `grep -rn "serde_json::Value" crates/sw-client/src`: `0` coincidencias en producción (1 coincidencia en `#[cfg(test)] mod tests`, línea 335).
- Consumidores reales verificados: `crates/sw-cli/src/commands/` (`lock.rs`, `unlock.rs`, `status.rs`, `ssh.rs`, `logins.rs`, `sync.rs`, `login.rs`, `pin.rs`) y `crates/sw-gui/src-tauri/src/lib.rs` (`get_agent_client` usando `sw_config::default_socket_path()`).

## Revisión

2027-06-03 (o antes si se incorpora activación por socket de `systemd`, pooling/reintentos de `AgentConnection` o cambios en el ciclo de vida del daemon definidos en `ADR-0008`).
