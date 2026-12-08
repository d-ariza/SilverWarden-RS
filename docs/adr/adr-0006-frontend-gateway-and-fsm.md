# ADR-0006 — Gateway tipado y máquina de estados finita en la GUI

**Fecha:** 2026-12-04
**Estado:** aceptado

## Contexto

La GUI (`crates/sw-gui`, Tauri v2 + Svelte 5 + TypeScript) consume el daemon a través de los comandos Tauri de `crates/sw-gui/src-tauri/src/lib.rs`, que a su vez hablan con `sw-agent` mediante el contrato IPC tipado de `sw-ipc` (ADR-0001).

Antes de Fase 3, cada vista llamaba a `invoke(...)` directamente y redeclaraba a mano las formas de los DTOs. Eso producía tres problemas:

1. **Deriva de tipos:** un cambio en un DTO de `sw-ipc` no rompía la compilación de TypeScript; el error aparecía en runtime.
2. **Lógica de invocación duplicada:** nombres de comando, parámetros y manejo de errores repetidos en cada `+page.svelte`.
3. **Estados de UI ad-hoc:** booleanos sueltos (`loading`, `locked`, `loggedIn`) que permitían combinaciones imposibles (por ejemplo, `unlocking` y `syncing` a la vez) y no describían la reconexión del socket.

## Decisión

1. **Generar los DTOs de TypeScript desde Rust con `ts-rs` (Fase 3.2).**
   - `crates/sw-ipc` declara el feature opcional `ts` (`ts = ["dep:ts-rs"]`, `ts-rs = { version = "10", optional = true }`).
   - Cada DTO de `crates/sw-ipc/src/dto.rs` deriva `TS` con `#[ts(export, export_to = "../../sw-gui/src/lib/types/generated/")]`.
   - `scripts/check-generated-types.sh` ejecuta `cargo test -p sw-ipc --features ts` y falla si `git diff --exit-code crates/sw-gui/src/lib/types/generated/` detecta tipos desactualizados.

2. **Un único gateway tipado hacia los comandos Tauri (Fase 3.4).**
   - `crates/sw-gui/src/lib/api/agent.ts` exporta `agent`, un objeto con un método por comando (`getStatus`, `unlock`, `login`, `lock`, `sync`, `listLogins`, `getLogin`, `listSshKeys`, `importSshKey`, `newSshKey`, `deleteSshKey`, `pinSet`, `pinUpdate`, `getConfig`, `setConfig`, `copyToClipboard`, `setMenuState`, `saveSettings`, `loadSettings`).
   - Cada método tipa entrada y salida con los DTOs generados; ninguna vista llama a `invoke` directamente.

3. **Máquina de estados finita explícita para la bóveda (Fase 3.5).**
   - `crates/sw-gui/src/lib/state/types.ts` define la unión discriminada `VaultStatus` con los estados `disconnected`, `needs_setup`, `logged_out`, `locked`, `unlocking`, `unlocked`, `syncing` y `error`.
   - `crates/sw-gui/src/lib/state/transitions.ts` contiene la tabla `TRANSITIONS` (estado → estados destino permitidos) y las funciones puras `canTransition`, `transitionStatus`, `statusFromAgent` y `classifyAgentError`.
   - `transitionStatus` lanza si la transición viola la tabla; `classifyAgentError` distingue desconexión del socket IPC, bóveda bloqueada y error genérico.
   - `crates/sw-gui/src/lib/state/vault.svelte.ts` mantiene el estado reactivo de Svelte 5 y solo aplica transiciones validadas.
   - `crates/sw-gui/src/lib/state/transitions.test.ts` cubre la tabla, las transiciones prohibidas, la traducción desde `AgentStatus` y la clasificación de errores.

4. **Login gráfico tipado y cambio de contrato IPC (SW-065).**
   - `sw-ipc` añade `Request::Login(LoginRequest)` y `ResponseData::LoginResult`, con `two_factor_required` obligatorio y la variante declarada antes de `Ack` para desambiguar el `ResponseData` `untagged`.
   - Se elimina `#[serde(alias = "Login")]` de `Request::SetSession`: con la nueva acción, el alias haría que un login real se interpretara como inyección de sesión. Ningún cliente del repo enviaba `action: "Login"` esperando `SetSession`.
   - El backend Tauri expone el comando `login` y la GUI lo consume con `agent.login(request)`; la contraseña maestra nunca se tipa en la capa web más allá del formulario.

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Mantener tipos TypeScript escritos a mano | Sin dependencia de `ts-rs` ni paso de generación | Deriva silenciosa respecto a `sw-ipc`; errores solo en runtime | Contradice el objetivo de contrato tipado de Fase 3 |
| Llamar a `invoke(...)` desde cada vista | Menos indirección aparente | Duplica nombres/parámetros y dispersa el manejo de errores | El gateway centraliza y permite tipar una sola vez |
| Booleanos sueltos o `if/else` por vista | Rápido de escribir al principio | Permite estados imposibles; reconexión y bloqueo no modelados | La FSM hace explícitas las transiciones válidas |
| Biblioteca externa de FSM (XState, etc.) | Herramientas y visualización | Dependencia adicional para una tabla pequeña y determinista | La tabla propia es suficiente y testeable sin runtime extra |
| Generar tipos con `ts-rs` + gateway + FSM propia | Un solo contrato, invocación centralizada, estados verificados y tests puros | Requiere paso de generación y mantener la tabla de transiciones | Elegida |

## Consecuencias

**Positivas:**
- Un cambio incompatible en `sw-ipc` rompe la generación de tipos o el chequeo de `check-generated-types.sh`, no la UI en runtime.
- Las vistas dependen de `agent` y de `VaultStatus`, no de detalles de Tauri ni de cadenas de comandos.
- Las transiciones ilegales (por ejemplo `locked → syncing`) fallan de forma determinista y están cubiertas por tests.
- La clasificación de errores separa desconexión del socket, bloqueo y fallo genérico, lo que permite mostrar la vista correcta.

**Negativas:**
- Hay que ejecutar la generación de tipos (`cargo test -p sw-ipc --features ts`) tras cambiar un DTO.
- La tabla `TRANSITIONS` debe actualizarse a mano cuando se añada un estado.
- `classifyAgentError` depende de patrones de texto de los mensajes de error del backend; si cambian esos mensajes hay que ajustar los patrones.

## Verificación

```bash
cargo test -p sw-ipc --features ts
./scripts/check-generated-types.sh
pnpm --dir crates/sw-gui check
pnpm --dir crates/sw-gui test
```

Resultados verificados (2026-12-04):
- `./scripts/check-generated-types.sh`: `exit 0`, `9` archivos TS generados y sin `any`.
- `pnpm --dir crates/sw-gui check`: `0` errores y `0` warnings de `svelte-check`.
- `pnpm --dir crates/sw-gui test`: `9 passed` (tabla de transiciones, clasificación de errores y gateway `agent.login`).

## Revisión

2027-06-04 (o antes si se añade un estado nuevo a `VaultStatus`, si `sw-gui` deja de usar Tauri o si aparece una segunda fuente de tipos distinta de `ts-rs`).
