# ADR-0001 — Contrato IPC tipado (`Request`/`Response` y DTOs explícitos)

**Fecha:** 2026-12-03
**Estado:** aceptado

## Contexto

En SilverWarden, el daemon `sw-agent` es el único propietario en memoria de `user_symmetric_key` y de la sesión descifrada del vault (`docs/01-analisis.md` §4.4). Tanto la CLI (`sw-cli`) como la interfaz gráfica Tauri (`crates/sw-gui/src-tauri/src/lib.rs`) operan como clientes IPC sobre un socket Unix local gestionado por `sw-ipc` y consumido a través de `sw-client`.

En la versión inicial del protocolo, los mensajes IPC usaban sobres genéricos basados en `serde_json::Value` y objetos construidos ad hoc con `serde_json::json!` en los handlers del agente. Esto generaba tres problemas concretos:

1. **Deriva silenciosa de esquema:** cambios en nombres de campos o tipos dentro de `sw-agent` no fallaban en compilación en `sw-cli`, `sw-client` ni `sw-gui`.
2. **Lectura defensiva frágil en clientes:** los consumidores debían extraer claves JSON manualmente con fallbacks silenciosos, ocultando errores de contrato.
3. **Ausencia de tipos compartidos con el frontend:** la GUI Svelte/TypeScript no podía generar ni validar sus interfaces contra las estructuras reales de Rust.

## Decisión

1. **Definir un contrato de transporte y mensajería tipado en `crates/sw-ipc/src/lib.rs`:**
   - Versionado explícito (`IPC_PROTOCOL_VERSION = 1`) y entramado con prefijo `u32` big-endian acotado por `MAX_IPC_MESSAGE_SIZE` (4 MiB) mediante `read_message`, `write_message` y errores tipados (`IpcError`).
   - Enum `Request` con `#[serde(tag = "action", content = "payload")]` que modela de forma exhaustiva las 20 operaciones del agente (`Status`, `Unlock`, `Lock`, `Sync`, `SyncData`, `ReloadVault`, `ListLogins`, `GetLogin`, `CreateLogin`, `DeleteLogin`, `ListSshKeys`, `ImportSshKey`, `NewSshKey`, `DeleteSshKey`, `SetSession`, `PinSet`, `PinUpdate`, `GetConfig`, `SetConfig`, `AgentShutdown`), preservando alias de retrocompatibilidad (`ListSSHKeys`, `ImportSSHKey`, `NewSSHKey`, `DeleteSSHKey`, `Login`).
   - Enum `Response` con `#[serde(tag = "status", content = "data")]` y únicamente dos variantes: `Ok(ResponseData)` y `Error { code: String, message: String }`.

2. **Declarar DTOs explícitos en `crates/sw-ipc/src/dto.rs` y generar tipos TypeScript:**
   - Siete DTOs principales compartidos por toda la pila: `AgentStatus`, `LoginSummary`, `LoginDetail`, `SyncResult`, `SshKeySummary`, `ConfigView` y `PinChangeResult`.
   - Bajo la feature opcional `ts` (`ts-rs` en `crates/sw-ipc/Cargo.toml`), estos 7 DTOs se exportan a `crates/sw-gui/src/lib/types/generated/` (`AgentStatus.ts`, `ConfigView.ts`, `LoginDetail.ts`, `LoginSummary.ts`, `PinChangeResult.ts`, `SshKeySummary.ts`, `SyncResult.ts`) y se validan con `scripts/check-generated-types.sh`.
   - Estructuras tipadas complementarias para payloads y acuses: `SyncPayload`, `OperationAck` (`#[serde(untagged, deny_unknown_fields)]`) y `ResponseData` (`#[serde(untagged)]` con `deserialize_into<T>()` y conversiones `From<...>`).

3. **Eliminar `serde_json::Value` y `serde_json::json!` en la frontera IPC y consumidores:**
   - `crates/sw-ipc/src/lib.rs` no usa `serde_json::Value`.
   - `crates/sw-agent/src/lib.rs` (`AgentDaemon::dispatch_request`) y `crates/sw-agent/src/handlers/` devuelven DTOs tipados y `ResponseData` sin `serde_json::json!`.
   - `crates/sw-client/src/lib.rs` (`AgentClient::call_ok<T>`, `AgentConnection::send_ok<T>`) deserializa DTOs concretos y traduce `Response::Error` a `ClientError`.
   - `crates/sw-gui/src-tauri/src/lib.rs` expone comandos Tauri tipados con los mismos DTOs de `sw-ipc`, sin `serde_json::Value`.

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Mantener `serde_json::Value` + `serde_json::json!` | Sin migración inicial; máxima flexibilidad de campos | Deriva silenciosa entre daemon, CLI y GUI; imposible generar tipos TS confiables | Perpetúa errores en tiempo de ejecución y viola el principio de frontera tipada |
| Protocolo binario propietario (p. ej. `bincode` o Protobuf) | Menor tamaño de trama y serialización más rápida | Rompe compatibilidad con pruebas/trazas JSON legibles; añade toolchain de generación externa (`protoc`) para un canal local de bajo volumen | Complejidad innecesaria para IPC local en socket Unix |
| Contrato JSON tipado en `sw-ipc` (`Request`/`Response` + DTOs + `ts-rs`) | Verificación en compilación Rust/TS, trazas JSON legibles, compatibilidad con alias existentes y tests golden | Exige sincronizar DTOs y regenerar `.ts` al cambiar esquemas; `ResponseData` untagged requiere orden cuidado de variantes | Elegida |

## Consecuencias

**Positivas:**
- La coherencia entre `sw-agent`, `sw-client`, `sw-cli` y `sw-gui` se verifica en compilación (`rustc`, `ts-rs`, `svelte-check`) y en tests de contrato/golden en `crates/sw-ipc/src/tests.rs`.
- Se eliminan accesos manuales por clave JSON y construcciones ad hoc con `serde_json::json!` en el daemon y en el puente Tauri.
- Los límites de tamaño de trama (`MAX_IPC_MESSAGE_SIZE`) y los códigos de error (`Response::Error`) quedan centralizados en un único crate (`sw-ipc`).

**Negativas:**
- Todo cambio de campo en un DTO requiere actualizar `crates/sw-ipc/src/dto.rs`, los tests golden y regenerar los 7 archivos `.ts` verificados por `scripts/check-generated-types.sh`.
- `ResponseData` usa `#[serde(untagged)]` para mantener el formato JSON plano en `"data"`, por lo que el orden de sus variantes (de más específica a más general) es contractual y debe preservarse.

**Deuda asumida (acotada a retrocompatibilidad en `crates/sw-ipc/src/dto.rs`):**
- Se mantienen tres escapes explícitos sobre `serde_json::Value` exclusivamente para compatibilidad con cargas externas/legacy: `OpaqueValue` en `Request::SetSession { token }`, los campos opcionales `profile`, `folders`, `ciphers` y `domains` de `SyncPayload` (sincronización con payloads pre-obtenidos de Bitwarden) y el fallback `ResponseData::Raw(serde_json::Value)`.

## Verificación

```bash
cargo test -p sw-ipc
./scripts/check-generated-types.sh
rg -n "serde_json::Value" crates/sw-ipc/src/lib.rs crates/sw-gui/src-tauri/src/lib.rs
rg -n "serde_json::json!" crates/sw-agent/src/handlers crates/sw-agent/src/lib.rs
```

Resultados verificados (2026-12-03):
- `cargo test -p sw-ipc`: `12 passed; 0 failed` (incluye tests golden de contrato y roundtrip de los 7 DTOs en `crates/sw-ipc/src/tests.rs`).
- `./scripts/check-generated-types.sh`: `exit 0` (`8 passed` en exportación `ts-rs`, `OK: tipos TS generados actualizados y sin 'any' (7 archivos)`).
- `rg -n "serde_json::Value" crates/sw-ipc/src/lib.rs crates/sw-gui/src-tauri/src/lib.rs`: `0` coincidencias.
- `rg -n "serde_json::json!" crates/sw-agent/src/handlers crates/sw-agent/src/lib.rs`: `0` coincidencias.

## Revisión

2027-06-03 (o antes si se introduce `IPC_PROTOCOL_VERSION = 2` o se retiran los campos legacy de `SyncPayload`).
