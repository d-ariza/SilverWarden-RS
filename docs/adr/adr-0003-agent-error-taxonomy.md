# ADR-0003 — Taxonomía de errores del agente (`AgentError`/`ClientError`) y códigos IPC estables

**Fecha:** 2026-12-04
**Estado:** aceptado

## Contexto

Cuando un cliente (`sw-cli` o `sw-gui/src-tauri`) invoca una operación sobre el daemon `sw-agent` vía `sw-client` y `sw-ipc` (`ADR-0001`, `ADR-0002`), los fallos deben distinguirse de forma determinista: no es lo mismo que el socket no exista (`SocketNotFound`), que la bóveda esté bloqueada (`locked`), que el PIN sea incorrecto (`invalid_pin`) o que falte un ítem (`not_found`).

Depender únicamente de cadenas de texto libres en español o hacer `contains(...)` sobre mensajes de error en cada cliente provoca fragilidad ante cambios de redacción, duplicación de heurísticas en CLI y GUI, y pérdida de distinción entre errores de transporte local y errores de dominio devueltos por el daemon.

## Decisión

1. **Establecer un sobre de error estructurado en el protocolo (`crates/sw-ipc/src/lib.rs`):**
   - `Response` (`#[serde(tag = "status", content = "data")]`) define la variante `Response::Error { code: String, message: String }` y el constructor `Response::error(code, message)`.
   - `code` transporta un identificador estable en `snake_case` pensado para consumo programático; `message` transporta la descripción legible para diagnóstico o presentación.

2. **Centralizar la taxonomía del servidor en `AgentError` (`crates/sw-agent/src/lib.rs`):**
   - `AgentError` (derivado con `thiserror::Error`) declara 10 variantes y expone `AgentError::code(&self) -> &'static str`.
   - En el borde de despacho IPC (`AgentDaemon::dispatch_request`, `crates/sw-agent/src/lib.rs`), todo `Err(err)` se serializa mediante un único punto de conversión:
     `Response::Error { code: err.code().to_string(), message: err.to_string() }`.

3. **Traducir códigos IPC y errores de transporte en `ClientError` (`crates/sw-client/src/lib.rs`):**
   - `ClientError` separa los fallos locales de transporte (`SocketNotFound(PathBuf)`, `ConnectionFailed(PathBuf, String)`, `SendFailed(String)`, `ReceiveFailed(String)` —incluyendo `From<sw_ipc::IpcError>`— e `Io(String)` desde `From<std::io::Error>`) de los errores remotos reportados por el daemon.
   - `ClientError::from_agent_error(code, message)` normaliza `code.to_ascii_lowercase()` (preservando retrocompatibilidad con códigos en mayúsculas como `"LOCKED"`) y lo convierte en variantes tipadas, usando `ClientError::AgentError { code, message }` como *fallback* compatible hacia adelante para códigos no mapeados explícitamente.
   - Esta traducción se aplica de forma uniforme en `AgentConnection::send`, `AgentConnection::send_ok` y `AgentClient::call_ok`.

### Tabla de mapeo `AgentError` → código IPC → `ClientError`

| Variante en `sw-agent` (`AgentError`) | Código IPC (`AgentError::code()`) | Traducción en `sw-client` (`ClientError::from_agent_error`) | Significado |
|---|---|---|---|
| `AgentError::Locked` | `"locked"` | `ClientError::Locked` | Bóveda bloqueada; requiere desbloqueo previo |
| `AgentError::InvalidPin` | `"invalid_pin"` | `ClientError::InvalidPin` | PIN incorrecto en desbloqueo o actualización |
| `AgentError::NotFound(msg)` | `"not_found"` | `ClientError::NotFound(msg)` | Recurso o acción no encontrados |
| `AgentError::Unauthorized(msg)` | `"unauthorized"` | `ClientError::Unauthorized(msg)` | Sesión ausente, expirada o denegada |
| `AgentError::ServerError(msg)` | `"server_error"` | `ClientError::ServerError(msg)` | Error interno o fallo del servidor upstream |
| `AgentError::Validation(msg)` | `"validation"` | `ClientError::Validation(msg)` | Entrada o payload inválido |
| `AgentError::Io(err)` | `"io"` | `ClientError::Io(msg)` | Error de E/S en el daemon |
| `AgentError::Ipc(err)` | `"ipc"` | `ClientError::AgentError { code, message }` | Error de protocolo/framing IPC en el daemon |
| `AgentError::SocketAlreadyInUse(path)` | `"socket_in_use"` | `ClientError::AgentError { code, message }` | Arranque rechazado: otra instancia usa el socket |
| `AgentError::Other(msg)` | `"agent_error"` | `ClientError::AgentError { code, message }` | Error genérico no clasificado del agente |

### Adaptación en consumidores finales

- **CLI (`crates/sw-cli/src/main.rs`, `impl From<ClientError> for CliError`):** preserva variantes de transporte (`SocketNotFound`, `ConnectionFailed`, `SendFailed`, `ReceiveFailed`, `Io`) y personaliza el texto accionable para `ClientError::InvalidPin` y `ClientError::Locked`.
- **GUI Tauri (`crates/sw-gui/src-tauri/src/lib.rs`, `map_client_error`):** transforma `ClientError` en mensajes de usuario (`String`) diferenciando `SocketNotFound`, `ConnectionFailed`, `InvalidPin` y `Locked`.

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Enviar solo un `String` de error en `Response::Error(String)` | Menos variantes y código inicial | Obliga a CLI y GUI a inspeccionar subcadenas del mensaje; cualquier cambio de texto rompe el comportamiento | Frágil y acoplado al idioma del mensaje |
| Serializar directamente un enum `ErrorCode` estricto en `sw-ipc` sin fallback | Exhaustividad en compilación en ambos extremos | Un código nuevo en `sw-agent` rompería la deserialización JSON en clientes más antiguos | Menor compatibilidad hacia adelante entre versiones |
| Códigos `String` estables en `Response::Error { code, message }` + mapeo tipado en `AgentError::code()` y `ClientError::from_agent_error()` con fallback `AgentError { code, message }` | Despacho tipado para casos conocidos, tolerancia a códigos nuevos y separación clara respecto a fallos de transporte | Requiere mantener alineados `AgentError::code()` y `ClientError::from_agent_error()` mediante tests | Elegida |

## Consecuencias

**Positivas:**
- `sw-cli` y `sw-gui` reaccionan a `Locked`, `InvalidPin` y fallos de socket por variante tipada, sin parsear texto libre.
- El punto de serialización de errores en el daemon es único (`AgentDaemon::dispatch_request`), evitando códigos inconsistentes entre handlers.
- La normalización `to_ascii_lowercase()` y el fallback `ClientError::AgentError { code, message }` mantienen compatibilidad con códigos legacy (`"LOCKED"`) y códigos futuros.

**Negativas:**
- Añadir un nuevo código de error de primera clase exige actualizar `AgentError::code()` en `sw-agent`, `ClientError::from_agent_error()` en `sw-client` y los mapeos en `sw-cli`/`sw-gui`, junto con sus tests unitarios.
- Los códigos `"ipc"`, `"socket_in_use"` y `"agent_error"` carecen de variante dedicada en `ClientError` y se reciben como `ClientError::AgentError { code, message }` (aceptable porque `ipc` y `socket_in_use` corresponden principalmente al arranque/transporte local del daemon).

## Verificación

```bash
grep -rn "Response::Error" crates/sw-agent/src crates/sw-client/src
cargo test -p sw-agent -p sw-client
```

Resultados verificados (2026-12-04):
- `grep -rn "Response::Error" crates/sw-agent/src crates/sw-client/src`: confirma el único punto de emisión en producción del daemon (`crates/sw-agent/src/lib.rs:447`) y los 3 puntos de traducción en `sw-client` (`crates/sw-client/src/lib.rs:119, 215, 226`).
- `cargo test -p sw-agent -p sw-client`:
  - `sw-agent`: `94 passed; 0 failed` (`2 ignored` manuales: `manual_logind`, `manual_polkit`), incluyendo `test_agent_error_code_all_variants`, `test_agent_error_display`, `test_agent_error_partial_eq_all_variants` y `test_agent_error_partial_eq_str`.
  - `sw-client`: `18 passed; 0 failed`, incluyendo `test_from_agent_error_all_codes`, `test_from_io_error`, `test_from_ipc_error`, `test_call_agent_error`, `test_call_ok_error` y `test_send_ok_error`.

## Revisión

2027-06-04 (o antes si se añaden nuevos códigos estables IPC, como códigos específicos de biometría o rate limiting, o si se introduce `IPC_PROTOCOL_VERSION = 2`).
