# Plan de Cierre Arquitectónico y Buenas Prácticas

> **Anexo histórico (2026-12-08).** La vista canónica, el estado vivo y la única tarea abierta (`4.2.7`) están en `docs/02-plan.md` §10. Este documento se conserva por trazabilidad del detalle de las 100 tareas y su evidencia; no se actualiza salvo errata.

**Versión:** 3.1  
**Fecha:** 2026-11-07  
**Ámbito:** SilverWarden-Rs (workspace Rust + Tauri/Svelte)  
**Referencia externa:** `../continuidad/04-buenas-practicas.md` (v1.1), fuera de este repo. Si se quiere una referencia interna, copiarla a `docs/04-buenas-practicas.md`.  
**Estado:** 🟡 Cerrado salvo `4.2.7` (ver `docs/02-plan.md` §10.3)  
**Alcance:** deuda arquitectónica y gates de calidad. No cierra deuda funcional (ver §9).

**Cambios v3.1 respecto a v3.0:**

- Se corrige el “Estado inicial”: `shared_vault_agent()` sigue existiendo y el contrato IPC sigue teniendo `serde_json::Value`.
- La Fase 2 mide **líneas de producción**, no líneas totales.
- Se añade la composición única de `VaultAgentServer` y la corrección de la inversión `sw-agent → sw-ssh-agent`.
- Se añade el eslabón que faltaba en el frontend: DTOs Rust → comandos Tauri tipados → `ts-rs` → gateway.
- Se añaden `cargo audit`, jobs de CI, Vitest, CSP y DoD por tarea.
- Se sustituye “Cero Deuda Técnica” por “Cierre de deuda arquitectónica” y se añade la tabla de DTs.

---

## 0. Cómo se lee este plan

Cada tarea es un checkbox. Ninguna tarea se cierra sin **salida real** de los comandos de verificación.

Los identificadores `X.Y` son de tarea; el número de sección del documento es independiente y se mantiene para trazabilidad con la v3.0.

Formato de tarea:

```text
- [ ] X.Y.Z — Título
  - Objetivo: qué se consigue.
  - Pasos: qué se hace, en orden.
  - Verificación: comando y resultado esperado.
  - DoD: criterio de aceptación.
```

Reglas:

- **Una tarea, un commit lógico.**
- **No se avanza de fase con tareas abiertas de la fase anterior**, salvo las marcadas como opcionales.
- **La evidencia va en el PR**: salida de los comandos, no un resumen.
- **Si un comando no se puede ejecutar en local, se ejecuta en CI y se enlaza el job.**

---

## 1. Decisiones fundacionales

1. **Sin excepciones heredadas:** todo archivo de **producción** que supere 800 líneas se divide. La alarma son 500 líneas.
2. **`AgentState` ≤ 6 campos por struct:** se compone de `SecurityContext`, `SessionContext` y `DaemonServices`.
3. **Un solo `VaultAgentServer` por proceso:** el daemon y el SSH agent comparten la misma instancia. Se elimina el singleton.
4. **Contrato IPC tipado de verdad:** `Request` y `Response` no transportan `serde_json::Value` en la frontera.
5. **El frontend no adivina respuestas:** DTOs Rust → comandos Tauri tipados → `ts-rs` → gateway.
6. **Determinismo:** `Clock` inyectable para el tiempo; `Notify`/`oneshot` para sincronización de IPC. Nada de `sleep` como mecanismo de sincronización.
7. **Los gates viven en CI**, no solo en la máquina del desarrollador.
8. **Cada decisión relevante deja un ADR.**

---

## 2. Estado inicial verificado

### 2.1. Lo que ya está hecho

- [x] `IpcRequest` e `IpcResponse` eliminados; `Request` y `Response` viven en `sw-ipc`.
- [x] `sw-client` existe y lo usan `sw-cli` y `sw-gui/src-tauri`.
- [x] `sw-agent/src/lib.rs` en ~750 líneas, con `handlers/` y `state/`.
- [x] `sw-cli/src/main.rs` en ~570 líneas, con `commands/`.
- [x] `AgentError` y `ClientError` con códigos estables (`locked`, `invalid_pin`, etc.).
- [x] `AgentState` tiene 13 campos y está localizado en `sw-agent/src/state/state.rs`.
- [x] No existen `ts-rs`, `Clock`, `FakeClock`, `scripts/` ni `docs/adr/`; las tareas de este plan son reales.

### 2.2. Lo que el plan v3.0 daba por cerrado y no lo está

| Claim v3.0                                       | Estado real                                                 | Evidencia                                                                                             |
| ------------------------------------------------ | ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| “Eliminado el singleton `shared_vault_agent()`”  | ❌ Sigue existiendo y se usa                                | `crates/sw-ssh-agent/src/lib.rs:981-996`, `crates/sw-cli/src/commands/agent.rs:23`                    |
| “`VaultAgentServer` inyectado por constructor”   | ❌ El daemon crea otra instancia distinta                   | `crates/sw-agent/src/lib.rs:317-320` frente a `crates/sw-ssh-agent/src/lib.rs:989`                    |
| “Eliminada la dependencia `sw-cli` → `sw-agent`” | ❌ `sw-cli` sigue dependiendo                               | `crates/sw-cli/Cargo.toml`, `crates/sw-cli/src/main.rs:259`, `crates/sw-cli/src/commands/agent.rs:15` |
| “Contrato IPC tipado”                            | ⚠️ Parcial: quedan `Value` en la frontera                   | `crates/sw-ipc/src/lib.rs:34,36,98`                                                                   |
| “`sw-client` es la fachada única”                | ⚠️ Cierto para framing; la GUI sigue construyendo el socket | `crates/sw-gui/src-tauri/src/lib.rs:83-86`                                                            |
| “Guía en `docs/04-buenas-practicas.md`”          | ❌ Ese archivo no existe                                    | La guía está en `../continuidad/04-buenas-practicas.md`                                               |

### 2.3. El bug que el plan no ve: dos vaults en el mismo proceso

`sw-cli agent start` arranca:

1. el daemon con `AgentDaemon::new()`, que crea `VaultAgentServer::default()`;
2. el servidor SSH con `SshAgentServer::for_shared_agent()`, que usa el singleton global.

Son **dos `VaultStore` distintos**. El daemon desbloquea el suyo (`crates/sw-agent/src/handlers/session.rs:74`); el SSH agent usa el otro, que nunca se desbloquea. No es solo deuda de P3: es un bug funcional y no tiene test.

---

## 3. Fase 1 — Arquitectura limpia del agente

**Objetivo de fase:** cumplir P2, P3, P6 y P8 en `sw-agent`, `sw-cli`, `sw-client` y `sw-ssh-agent`.

### 1.1. Puerto `Clock` y determinismo

- [x] **1.1.1 — Crear el puerto `Clock`**
  - Objetivo: aislar el tiempo real detrás de una interfaz.
  - Pasos:
    - Crear `crates/sw-agent/src/ports/clock.rs`.
    - Definir `pub trait Clock: Send + Sync { fn now(&self) -> std::time::Instant; }`.
    - Implementar `SystemClock`.
    - Implementar `FakeClock` con `advance(Duration)` e interior mutabilidad (`Mutex`/`RwLock`).
  - Verificación: `cargo test -p sw-agent` compila y los tests de `Clock` pasan.
  - DoD: no se usa `tokio::time::Instant` en el puerto; el trait no depende de Tokio.

- [x] **1.1.2 — Inyectar `Clock` en `PinCache`**
  - Objetivo: que el TTL sea determinista.
  - Pasos:
    - Añadir `clock: Arc<dyn Clock>` a `PinCache`.
    - Sustituir `tokio::time::Instant::now()` por `self.clock.now()`.
    - Actualizar `PinCache::new` y todos sus usos.
  - Verificación: `cargo test -p sw-agent pin_cache`.
  - DoD: `PinCache` no llama a `Instant::now()` directamente.

- [x] **1.1.3 — Inyectar `Clock` en el idle monitor**
  - Objetivo: que `spawn_idle_monitor` no dependa del reloj real.
  - Pasos:
    - Pasar `Arc<dyn Clock>` a `spawn_idle_monitor`.
    - Sustituir el cálculo de `last_activity.elapsed()` por `clock.now() - last_activity`.
    - Mantener el intervalo de comprobación, pero inyectable o configurable en tests.
  - Verificación: `cargo test -p sw-agent idle_monitor`.
  - DoD: los tests de idle monitor no usan `sleep` para avanzar el tiempo.

- [x] **1.1.4 — Reemplazar los `sleep` de `PinCache`**
  - Objetivo: eliminar los 4 `sleep` de TTL.
  - Pasos:
    - Localizar los tests en `crates/sw-agent/src/tests.rs` (líneas ~2581-2611).
    - Sustituir `tokio::time::sleep(...)` por `fake_clock.advance(...)`.
  - Verificación: `grep -n "sleep" crates/sw-agent/src/tests.rs` no muestra líneas en los tests de `PinCache`.
  - DoD: los tests de TTL pasan 50 veces seguidas sin fallos.

- [x] **1.1.5 — Sustituir los `sleep` de sincronización de IPC**
  - **Estado real (2026-11-13):** completado (incluyendo `1.1.5b`). Sustituidos los 9 `tokio::time::sleep` de `crates/sw-cli/src/tests.rs` y el de `crates/sw-agent/src/tests.rs` por el helper `wait_until(desc, timeout, cond)`.
  - Objetivo: que los tests no esperen a que “arranque algo”.
  - Pasos:
    - Identificar los `sleep` que esperan a que el servidor/cliente esté listo (14 en `sw-agent`, 8 en `sw-cli`).
    - Sustituirlos por `tokio::sync::Notify`, `oneshot` o un helper `wait_until(predicado, timeout)`.
    - No usar `Clock` para esto: no es tiempo de negocio, es sincronización.
  - Verificación: `grep -rn "tokio::time::sleep" crates/sw-agent/src/tests.rs crates/sw-cli/src/tests.rs` solo muestra casos justificados y documentados.
  - DoD: la suite no depende de esperas fijas; no hay `sleep` como mecanismo de sincronización.

- [x] **1.1.6 — Verificación de fase**
  - `cargo test -p sw-agent`
  - `cargo test -p sw-cli`
  - `cargo clippy -p sw-agent -p sw-cli --all-targets -- -D warnings`
  - Ejecutar la suite 50 veces: `for i in $(seq 1 50); do cargo test -p sw-agent --quiet || break; done`
  - DoD: 50/50 en verde y sin pausas de tiempo real en los tests de TTL.
  - **Evidencia (2026-11-13):** `50/50` ejecuciones de `cargo test -p sw-agent --quiet` en verde (77 passed, 0 failed en cada iteración); `cargo test -p sw-cli` en verde (122 unitarios + 10 integración, 0 failed); `cargo clippy -p sw-agent -p sw-cli --all-targets -- -D warnings` sin warnings; `rg -n "std::thread::sleep|tokio::time::sleep" crates/sw-agent/src crates/sw-cli/src` muestra únicamente los 2 sondeos internos de `wait_until` (`crates/sw-agent/src/tests.rs:14`, `crates/sw-cli/src/tests.rs:1186`) y el test unitario del reloj real `SystemClock` (`crates/sw-agent/src/ports/clock.rs:70`, `test_system_clock_advances`), sin ningún sleep de TTL.

### 1.2. Subdivisión de `AgentState`

- [x] **1.2.1 — Definir `SecurityContext`**
  - Campos: `biometrics`, `pin_cache`, `keyring`, `notifier`, `clock`, `last_activity`.
  - Límite: 6 campos.
  - Verificación: `cargo check -p sw-agent`.

- [x] **1.2.2 — Definir `SessionContext`**
  - Campos: `sessions`, `is_locked`, `has_pin`.
  - Límite: 3 campos.
  - Verificación: `cargo check -p sw-agent`.

- [x] **1.2.3 — Definir `DaemonServices`**
  - Campos: `vault_agent`, `api_client`, `shutdown_sender`, `config`, `config_directory`.
  - Límite: 5 campos.
  - Verificación: `cargo check -p sw-agent`.

- [x] **1.2.4 — Componer `AgentState`**
  - `AgentState { security: SecurityContext, session: SessionContext, services: DaemonServices }`.
  - Total: 3 campos.
  - Verificación: `grep -A 6 "pub struct AgentState" crates/sw-agent/src/state/state.rs`.

- [x] **1.2.5 — Actualizar handlers**
  - Objetivo: que los handlers sigan recibiendo `&mut AgentState` compuesto.
  - Pasos:
    - No intentar “un sub-contexto por handler”: `handle_unlock`, `handle_sync` y `handle_list_logins` necesitan 2-3 contextos.
    - Acceder a `state.security`, `state.session` y `state.services` desde el handler.
    - Mantener la firma `&mut AgentState` para no duplicar variantes.
  - Verificación: `cargo test -p sw-agent` y `cargo clippy -p sw-agent -- -D warnings`.
  - DoD: cada sub-struct tiene ≤6 campos; `AgentState` tiene 3.

- [x] **1.2.6 — Actualizar constructores y métodos**
  - `AgentState::new`, `load_or_default_with`, `with_vault_agent`, `with_config_directory`, `vault_path`, `touch_activity`.
  - Verificación: `cargo test -p sw-agent` en verde.

- [x] **1.2.7 — Test de composición**
  - Un test que construya `AgentState` con `FakeClock` y verifique que los tres contextos se actualizan correctamente.
  - Verificación: `cargo test -p sw-agent agent_state`.

### 1.3. Composición única de `VaultAgentServer`

- [x] **1.3.1 — Eliminar el singleton**
  - Borrar `static SHARED_VAULT_AGENT` y `pub fn shared_vault_agent()` de `crates/sw-ssh-agent/src/lib.rs`.
  - Verificación: `grep -rn "shared_vault_agent" crates/` vacío.

- [x] **1.3.2 — Eliminar `for_shared_agent`**
  - Borrar `SshAgentServer::for_shared_agent`.
  - Verificación: `grep -rn "for_shared_agent" crates/` vacío.

- [x] **1.3.3 — Crear la composición en `sw-cli`**
  - En `crates/sw-cli/src/commands/agent.rs`:
    - Crear un solo `let vault_agent = Arc::new(VaultAgentServer::default());`.
    - Construir `let daemon = AgentDaemon::with_vault_agent(AgentState::load_or_default_with(vault_agent.clone()), vault_agent.clone());`.
    - Arrancar el daemon con `sw_agent::run_agent_daemon_with_shutdown(&agent_sock, daemon, shutdown_future)`.
    - Construir `SshAgentServer::new(ssh_sock, (*vault_agent).clone())`.
  - Verificación: el código compila y ambos servidores comparten la misma instancia.

- [x] **1.3.4 — `AgentDaemon::new()` deja de crear su propio agente**
  - Opción A: eliminar `AgentDaemon::new()` y usar siempre `with_vault_agent`.
  - Opción B: mantener `new()` solo para tests y documentarlo.
  - Verificación: `grep -rn "VaultAgentServer::default()" crates/sw-agent/src/lib.rs` no aparece en producción.

- [x] **1.3.5 — Test de integración del vault compartido**
  - Arrancar daemon y SSH agent con la misma instancia.
  - Desbloquear por el daemon.
  - Pedir `ListSshKeys` por el socket SSH y comprobar que devuelve las claves.
  - Verificación: `cargo test -p sw-cli shared_vault`.
  - DoD: el test falla si se vuelven a crear dos instancias.

### 1.4. Dirección de dependencias

- [x] **1.4.1 — Mover `VaultAgentServer` a un crate neutral**
  - Opción recomendada: crear `crates/sw-vault-agent` con `VaultAgentServer`, `ApprovalProvider` y la lógica de sesión. Ese crate depende de `sw-vault`, `sw-crypto`, `sw-systemauth`, `sw-bitwarden-api`, `sw-notify` y `russh`.
  - `sw-agent` y `sw-ssh-agent` dependen de `sw-vault-agent`.
  - Alternativa: mantenerlo en `sw-ssh-agent` y documentar la excepción con ADR-0007.
  - Verificación: `cargo tree -p sw-agent | grep sw-ssh-agent` vacío.
  - DoD: el núcleo no depende del adaptador SSH.

- [x] **1.4.2 — Ajustar dependencias**
  - `sw-agent` puede mantener `sw-ssh-agent` solo como `dev-dependency` si los tests usan `generate_test_ed25519`.
  - `sw-ssh-agent` depende de `sw-vault-agent`.
  - Verificación: `cargo tree -p sw-agent --edges normal | grep sw-ssh-agent` vacío.

- [x] **1.4.3 — Verificación de fase**
  - `cargo tree -p sw-agent`
  - `cargo tree -p sw-ssh-agent`
  - `cargo test --workspace`
  - DoD: no hay ciclos ni dependencias del núcleo hacia adaptadores.

### 1.5. Centralización de rutas

- [x] **1.5.1 — Crear el módulo de rutas**
  - Opción recomendada: `crates/sw-config/src/paths.rs` con `default_socket_path()` y `default_ssh_agent_socket_path()`.
  - Opción alternativa: `crates/sw-paths`.
  - No ponerlo en `sw-client`: `sw-agent` (servidor) no debe depender de `sw-client` (cliente).
  - Verificación: `cargo check -p sw-config`.

- [x] **1.5.2 — Usar la función en todos los consumidores**
  - `sw-agent/src/lib.rs` deja de definir `default_socket_path`.
  - `sw-cli/src/main.rs` importa desde `sw-config`.
  - `sw-gui/src-tauri/src/lib.rs` deja de hardcodear `~/.silverwarden.sock`.
  - Verificación: `grep -rn "silverwarden.sock" crates/` solo aparece en `sw-config` y tests.

- [x] **1.5.3 — Corregir la verificación de la dependencia**
  - No afirmar que mover la ruta elimina `sw-cli → sw-agent`: `sw-cli` sigue usando `sw_agent::run_agent`.
  - Si se quiere eliminar esa dependencia, separar el binario del daemon (ver 1.5.4).
  - Verificación: `cargo tree -p sw-cli | grep sw-agent` documenta la dependencia real.
  - **Evidencia (2026-11-13):** `cargo tree -p sw-cli | rg sw-agent` →
    `├── sw-agent v0.1.0 (/home/hermes/Proyectos/SilverWarden-RS/SilverWarden-Rs/crates/sw-agent)`.
    Documentada como dependencia esperada en `scripts/check-deps.sh` y corregida la afirmación previa en ADR-0008 §1.

- [x] **1.5.4 — Decidir el arranque del daemon**
  - Opción A: `sw-cli agent start` sigue siendo el entrypoint y `sw-cli` depende de `sw-agent` (aceptado y documentado).
  - Opción B: `sw-agent` se convierte en binario real (`src/main.rs` sirve el socket) y `sw-cli` lo executa.
  - Verificación: `cargo run -p sw-agent` no termina inmediatamente (si se elige B).
  - DoD: la decisión queda en ADR-0008.
  - **Evidencia (2026-11-13):** Opción A aceptada en
    `docs/adr/adr-0008-daemon-entrypoint-and-paths.md`. `sw-cli agent start`
    compone `VaultAgentServer`, lanza `run_agent` + `SshAgentServer`, espera
    `Ctrl+C` y limpia los sockets. `sw-agent/src/main.rs` queda como utilidad de
    desarrollo, no como entrypoint.

---

## 4. Fase 2 — Modularización de monolitos

**Objetivo de fase:** cumplir P6 midiendo **líneas de producción**, no líneas totales.

### 2.1. Criterio de medición

- [x] **2.1.1 — Corregir `scripts/check-file-size.sh`**
  - Contar solo código fuera de `#[cfg(test)]`.
  - Excluir `tests.rs`, `tests/`, `target/` y `fuzz/`.
  - Fallar con código 1 si un archivo de producción supera 800 líneas.
  - Avisar (sin fallar) entre 500 y 800.
  - Verificación: el script falla con un archivo de prueba de 801 líneas y pasa con el repo actual.
  - **Estado real (2026-11-14):** `scripts/check-file-size.sh` creado con `--self-test`.
    El repo **no pasa todavía**: detecta 2 violaciones reales
    (`sw-vault/src/lib.rs` 1.376 y `sw-bitwarden-api/src/lib.rs` 1.005), que son
    exactamente 2.2.2 y 2.2.3. El self-test sí pasa (600 → WARN, 801 → exit 1,
    tests excluidos).
  - **Evidencia:** `./scripts/check-file-size.sh --self-test` → `SELF-TEST OK`;
    `./scripts/check-file-size.sh` → `Archivos medidos: 57 · violaciones: 2 · avisos: 7`.

- [x] **2.1.2 — Mover tests inline a archivos separados**
  - Hay 18 archivos con `mod tests { ... }` inline (22 archivos con `#[cfg(test)]` auxiliares).
  - Moverlos a `tests.rs` o `tests/` como parte del split de cada archivo.
  - Verificación: `grep -rn "#\[cfg(test)\]" crates --include="*.rs"` solo aparece en `tests.rs`/`tests/` y en módulos pequeños justificados.
  - DoD: el gate de tamaño y el de cobertura son medibles sin heurísticas.
  - **Estado real (2026-11-14):** movidos los 3 bloques grandes:
    - `sw-vault/src/lib.rs` (1.390 líneas de test) → `sw-vault/src/tests.rs`;
    - `sw-bitwarden-api/src/lib.rs` (1.644) → `sw-bitwarden-api/src/tests.rs`;
    - `sw-bitwarden-api/src/websocket.rs` (681) → `sw-bitwarden-api/src/websocket_tests.rs`
      (declarado con `#[path = "websocket_tests.rs"]` porque `websocket` es un módulo de archivo).
  - **Evidencia:** `rg -n "mod tests \{"` en los 3 archivos → 0;
    `cargo test -p sw-vault -p sw-bitwarden-api` → 30 + 64 passed, 0 failed;
    `./scripts/check-file-size.sh` → `sw-vault` 1.375 y `sw-bitwarden-api` 1.004
    (ahora se mide solo producción, sin el bloque de tests).

- [x] **2.1.3 — Corregir `scripts/coverage-production.py`**
  - Ejecutar `cargo llvm-cov` con `--ignore-filename-regex` para `tests?\.rs$` y `tests/`.
  - Excluir también `#[cfg(test)]` inline: moverlos a archivos separados. Si se usa nightly, `#[coverage(off)]` es una alternativa.
  - Comprobar cobertura de producción ≥90%.
  - Verificación: el script informa del porcentaje y falla por debajo de 90.
  - **Estado real (2026-11-14):** `scripts/coverage-production.py` creado, con
    `--threshold` y `--reuse`. Ignora `tests.rs`, `*_tests.rs`, `tests/` y `fuzz/`,
    y descarta rutas de otro checkout (21 entradas de
    `/home/hermes/Proyectos/SilverWarden-RS/crates/...`, que no existen).
  - **Cobertura medida: 88.08 %**, por debajo del objetivo de 90 %. El gate
    funciona y falla; la brecha se cierra en 4.2.2 subiendo tests, no bajando el
    umbral.
  - **Evidencia:** `python3 scripts/coverage-production.py --threshold 101` → exit 1;
    `python3 scripts/coverage-production.py` → `cobertura producción: 88.08%` y exit 1.

**Medición actual** (producción = líneas antes de `mod tests`; auditada 2026-11-13):

| Archivo                             | Total | Producción | Veredicto P6          |
| ----------------------------------- | ----: | ---------: | --------------------- |
| `sw-vault/src/lib.rs`               | 1.377 |  **1.375** | Viola                 |
| `sw-bitwarden-api/src/lib.rs`       | 1.006 |  **1.004** | Viola                 |
| `sw-agent/src/lib.rs`               |   768 |        766 | Alarma                |
| `sw-config/src/lib.rs`              | 1.713 |        701 | Alarma                |
| `sw-vault-agent/src/agent.rs`       |   662 |        662 | Alarma                |
| `sw-ssh-agent/src/lib.rs`           | 2.166 |        637 | Correcto (aviso >500) |
| `sw-cli/src/main.rs`                |   556 |        554 | Alarma                |
| `sw-bitwarden-api/src/websocket.rs` |   533 |        532 | Alarma                |
| `sw-agent/src/handlers/session.rs`  |   522 |        522 | Alarma                |
| `sw-systemauth/src/lib.rs`          |   869 |        406 | Correcto              |

> Medición 2026-11-14 tras 2.1.2, con `./scripts/check-file-size.sh`.
> `sw-vault` y `sw-bitwarden-api` ya no incluyen tests inline: viven en
> `tests.rs`, por eso el total baja a ~1.377 / ~1.006.

### 2.2. Splits obligatorios (violan P6)

- [x] **2.2.1 — `sw-ssh-agent/src/lib.rs` (cerrada por 1.4)**
  - **Estado real (2026-11-13):** 638 líneas de producción; `VaultAgentServer` vive en `sw-vault-agent`. No requiere split adicional.
  - Verificación: `awk '/^(pub )?mod tests/{print NR-1; exit}' crates/sw-ssh-agent/src/lib.rs` → 638; `cargo test -p sw-ssh-agent`.

- [x] **2.2.2 — `sw-vault/src/lib.rs` (1.375 líneas de producción)**
  - Extraer `store.rs` (store y concurrencia).
  - Extraer `models.rs` (modelos y tipos de ciphers).
  - Extraer `decrypt.rs` (descifrado y resolución de claves).
  - Extraer `storage.rs` (persistencia y permisos `0600`).
  - Dejar `lib.rs` < 300 líneas.
  - Verificación: `cargo test -p sw-vault`, `cargo clippy -p sw-vault -- -D warnings`, `wc -l` producción ≤800.
  - **Estado real (2026-11-14):** dividido en `models.rs` (484), `decrypt.rs` (402 tras cerrar DT-38 con `VaultStore::resolve_cipher_key`; originalmente 438 en el split),
    `store.rs` (332) y `storage.rs` (136); `lib.rs` queda en 18 líneas antes de
    `mod tests;` (19 totales). 0 violaciones y 0 avisos en `sw-vault` en
    `./scripts/check-file-size.sh`. `cargo test -p sw-vault` (41 passed, incluidos
    11 `caracterizacion_*`), `cargo test -p sw-agent -p sw-vault-agent`,
    `cargo clippy -p sw-vault --all-targets -- -D warnings` y
    `cargo fmt --all -- --check` en verde.

- [x] **2.2.3 — `sw-bitwarden-api/src/lib.rs` (1.004 líneas de producción)**
  - Extraer `client.rs` (cliente HTTP autenticado).
  - Extraer `sync.rs` (sincronización de vault).
  - Extraer `auth.rs` (autenticación y 2FA).
  - Dejar `lib.rs` < 300 líneas.
  - Verificación: `cargo test -p sw-bitwarden-api`, `cargo clippy -p sw-bitwarden-api -- -D warnings`, `wc -l` producción ≤800.
  - **Estado real (2026-11-14):** dividido en `auth.rs` (489), `client.rs` (401)
    y `sync.rs` (110); `lib.rs` queda en 35 líneas antes de `mod tests;` (36
    totales). `./scripts/check-file-size.sh` pasa completo (`Archivos medidos: 64 ·
    violaciones: 0 · avisos: 7`). `cargo test -p sw-bitwarden-api` (72 passed,
    incluidos 8 `caracterizacion_*`), `cargo test -p sw-agent` (77 passed + 2
    manuales ignorados), `cargo clippy -p sw-bitwarden-api --all-targets -- -D
    warnings`, `cargo fmt --all -- --check` y `cargo check --workspace --exclude
    sw-gui` en verde.

- [x] **2.2.4 — Tests de caracterización antes de cada split**
  - Antes de mover código, capturar el comportamiento actual: tests existentes, snapshots de respuestas o fixtures.
  - Refactorizar sin cambiar la salida.
  - Verificación: los tests de caracterización pasan antes y después.
  - DoD: ningún split cambia comportamiento observable.
  - **Estado real (2026-11-14):** añadidos **19 tests** con prefijo `caracterizacion_`:
    - `sw-vault/src/tests.rs` (11): enums numéricos, claves JSON de `URI`, `Field`,
      `LoginCipher`, `SSHKeyCipher`, `Card`, `Identity`, `SecureNoteCipher`,
      `Folder`, `Organization`, `Profile`, `Cipher`, `SyncData`,
      `DecryptedCipher` y `VaultSshKey`; `null` → vec vacío; tipos numéricos; `Display` de errores.
    - `sw-bitwarden-api/src/tests.rs` (8): `Display` de `ApiError`, JSON y
      defaults de `PreloginResponse`, parseo de 2FA, mapeo de `TwoFactorProvider`,
      constantes de cliente, `RequestBody` y `decrypt_enc_key("")`.
  - **Evidencia (antes del split):**
    - `cargo test -p sw-vault caracterizacion` → 11 passed, 0 failed.
    - `cargo test -p sw-bitwarden-api caracterizacion` → 8 passed, 0 failed.
    - `cargo test --workspace` → 508 passed, 0 failed.
    - `cargo fmt --all -- --check` y `cargo clippy -p sw-vault -p sw-bitwarden-api --all-targets -- -D warnings` → limpios.

### 2.3. Limpieza de zona de alarma y cohesión (originalmente opcional; ejecutada al 100 % en Fase 2)

> **Nota de ejecución (2026-11-14):** Aunque el plan original clasificaba `2.3.1`–`2.3.3` como mejoras opcionales (ninguna superaba el límite P6 de 800 líneas de producción) que podían diferirse tras la v1.0, durante la Fase 2 se decidió explícitamente ejecutarlas y verificarlas todas antes del cierre. **Ninguna de las tres quedó diferida.**

- [x] **2.3.1 — `sw-config/src/lib.rs` (695 líneas de producción → dividido por decisión explícita en fase 2)**
  - Extraídos los módulos reales de producción manteniendo intactos los re-exports públicos de `sw_config`:
    - `crates/sw-config/src/defaults.rs`: 104 líneas (`TINK_HEADER`, `NONCE_LEN`, `KDF_*`, `DEFAULT_PIN_CACHE_TTL_SECS`, `DEFAULT_IDLE_TTL_SECS`, `derive_server_urls`, `RuntimeConfig`).
    - `crates/sw-config/src/migration.rs`: 147 líneas (`MIGRATION_SUCCESS_MSG`, `get_old_config_path`, `get_new_config_path`, `migrate_old_path*`, `backup_config`, `run_migration*`).
    - `crates/sw-config/src/model.rs`: 453 líneas (`ConfigError`, helpers de clave/PIN/cifrado, `ConfigFile`, `LoginToken`).
    - `crates/sw-config/src/paths.rs`: 83 líneas (creado en 1.5.1, sin cambios en 2.3.1).
    - `crates/sw-config/src/tests.rs`: 1003 líneas (tests unitarios extraídos de `lib.rs`).
    - `crates/sw-config/src/lib.rs`: 28 líneas totales (27 líneas antes de `#[cfg(test)] mod tests;`).
  - Verificación real:
    - `./scripts/check-file-size.sh` → OK (`Archivos medidos: 67 · violaciones: 0 · avisos: 6`; `sw-config` queda sin avisos ni violaciones).
    - `cargo test -p sw-config -p sw-agent` → `sw-config` unittests `36 passed; 0 failed; 0 ignored` + `tests/test_parity.rs` `0 passed; 0 failed; 1 ignored` (`uses 2 GiB of RAM, run manually`); `sw-agent` unittests `77 passed; 0 failed; 0 ignored` + `manual_logind` `1 ignored` + `manual_polkit` `1 ignored` (doc-tests `0`).
    - `cargo clippy -p sw-config --all-targets -- -D warnings`, `cargo fmt --all -- --check` y `cargo check --workspace` → OK (exit 0).

- [x] **2.3.2 — `sw-bitwarden-api/src/websocket.rs` (532 líneas de producción → dividido por decisión explícita en fase 2)**
  - Extraídos los submódulos reales manteniendo intactos los re-exports públicos y `#[path = "websocket_tests.rs"]`:
    - `crates/sw-bitwarden-api/src/websocket/protocol.rs`: 193 líneas (`NOTIFICATION_*`, `NotificationMessage`, `MsgPackValue`, `parse_message_pack`, `parse_raw_msgpack`, `encode_notification_message`, `build_hub_url`).
    - `crates/sw-bitwarden-api/src/websocket/connection.rs`: 134 líneas (`WsStream`, `WebsocketClient` y su `impl`).
    - `crates/sw-bitwarden-api/src/websocket/dispatcher.rs`: 212 líneas (`run_websocket_daemon`, `run_websocket_daemon_with_options`, `get_or_create_api_client`).
    - `crates/sw-bitwarden-api/src/websocket.rs`: 20 líneas totales (`17` líneas antes de `#[cfg(test)]`).
    - `crates/sw-bitwarden-api/src/websocket_tests.rs`: 686 líneas (añadidos los imports explícitos que antes heredaba por `use super::*;`).
  - Verificación real:
    - `./scripts/check-file-size.sh` → OK (`Archivos medidos: 70 · violaciones: 0 · avisos: 5`; desaparece el `WARN` de `websocket.rs`, `sw-bitwarden-api` queda sin avisos ni violaciones).
    - `cargo test -p sw-bitwarden-api -p sw-agent` → `sw-bitwarden-api` unittests `72 passed; 0 failed; 0 ignored`; `sw-agent` unittests `77 passed; 0 failed; 0 ignored` + `manual_logind` `1 ignored` + `manual_polkit` `1 ignored` (doc-tests `0`).
    - `cargo clippy -p sw-bitwarden-api --all-targets -- -D warnings` y `cargo fmt --all -- --check` → OK (exit 0).

- [x] **2.3.3 — `sw-systemauth/src/lib.rs` (405 líneas de producción / 869 totales → dividido por decisión explícita en fase 2)**
  - Nota de arquitectura: `sw-systemauth` no implementa PAM; la autenticación del sistema vía Polkit D-Bus ya reside en `crates/sw-systemauth/src/biometrics.rs` (181 líneas). Se extrajo por cohesión `session.rs`, `process.rs` y `tests.rs`, manteniendo intactos los re-exports públicos de `sw_systemauth`:
    - `crates/sw-systemauth/src/session.rs`: 178 líneas (`CallingContext`, `AuthSession`, `SessionType`, `Session`, `SessionStore`).
    - `crates/sw-systemauth/src/process.rs`: 224 líneas (`ProcessInfo`, `resolve_username`, `parse_proc_stat`, `get_process_info`, `get_process_start_time`, `resolve_calling_context_with_lookup`, `get_calling_context_for_pid`, `get_calling_context`).
    - `crates/sw-systemauth/src/biometrics.rs`: 181 líneas (sin cambios).
    - `crates/sw-systemauth/src/tests.rs`: 449 líneas (tests unitarios extraídos de `lib.rs`).
    - `crates/sw-systemauth/src/lib.rs`: 13 líneas totales (`11` líneas antes de `#[cfg(test)]`).
  - Verificación real:
    - `./scripts/check-file-size.sh` → OK (`Archivos medidos: 72 · violaciones: 0 · avisos: 5`; todos los archivos de `sw-systemauth` quedan por debajo de 225 líneas).
    - `cargo test -p sw-systemauth -p sw-agent -p sw-ssh-agent` → `sw-systemauth` unittests `24 passed; 0 failed; 0 ignored`; `sw-ssh-agent` unittests `20 passed; 0 failed; 0 ignored`; `sw-agent` unittests `77 passed; 0 failed; 0 ignored` + `manual_logind` `1 ignored` + `manual_polkit` `1 ignored` (doc-tests `0`).
    - `cargo clippy -p sw-systemauth --all-targets -- -D warnings` y `cargo fmt --all -- --check` → OK (exit 0).

- [x] **2.3.4 — Criterio obligatorio vs. mejora en `2.3.x` (sin diferimientos en la ejecución real)**
  - Plan original: clasificaba `2.3.1`–`2.3.3` como mejoras de alarma/cohesión que no bloqueaban el cierre ni tenían obligación de entrar en v1.0.
  - DoD: el plan distingue “obligatorio” (`§2.2`, >800 líneas de producción) de “mejora” (`§2.3`, ≤800 líneas).
  - **Estado real (2026-11-14):** La distinción `obligatorio` (`§2.2`) vs. `mejora` (`§2.3`) queda mantenida en el plan, pero **no se difirió ninguna tarea de `2.3.x`**: por decisión explícita en Fase 2 se ejecutaron, probaron y cerraron las tres (`2.3.1`, `2.3.2` y `2.3.3`). No quedan ítems pendientes ni fuera de v1.0 en `§2.3`.

### 2.4. Verificación de fase

- [x] **2.4.1 — Ejecutar los gates**
  - `./scripts/check-file-size.sh`
  - `cargo test --workspace`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo fmt --all -- --check`
  - DoD: 3 splits obligatorios cerrados; 0 archivos de producción >800.
  - **Evidencia real (2026-11-14):**
    - `./scripts/check-file-size.sh` → exit `0`: `Archivos medidos: 72 · violaciones: 0 · avisos: 5` — `OK: ningún archivo de producción supera 800 líneas.`
      - Avisos restantes (todos ≤766 líneas de producción): `crates/sw-agent/src/handlers/session.rs` (522), `crates/sw-cli/src/main.rs` (554), `crates/sw-ssh-agent/src/lib.rs` (637), `crates/sw-vault-agent/src/agent.rs` (662), `crates/sw-agent/src/lib.rs` (766).
    - `cargo test --workspace` → exit `0` (**508 passed, 0 failed, 5 ignored**; doc-tests `0`):
      - `sw-agent`: `77 passed` (`src/lib.rs`), `0` (`src/main.rs`), `1 ignored` (`tests/manual_logind.rs`), `1 ignored` (`tests/manual_polkit.rs`).
      - `sw-bitwarden-api`: `72 passed`.
      - `sw-cli`: `122 passed` (`src/main.rs`) + `10 passed` (`tests/integration.rs`).
      - `sw-client`: `4 passed`.
      - `sw-config`: `36 passed` (`src/lib.rs`), `1 ignored` (`tests/test_parity.rs`).
      - `sw-crypto`: `66 passed`.
      - `sw-ipc`: `8 passed`.
      - `sw-notify`: `5 passed` (`src/lib.rs`), `2 ignored` (`tests/manual_dbus.rs`).
      - `sw-ssh-agent`: `20 passed`.
      - `sw-systemauth`: `24 passed`.
      - `sw-vault`: `41 passed`.
      - `sw-vault-agent`: `23 passed`.
      - `sw-autotype`, `sw-browserbiometrics`: `0 passed`.
    - `cargo clippy --workspace --all-targets -- -D warnings` → exit `0`.
    - `cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml` → exit `0` (`sw-gui` verificado aparte).
    - `cargo fmt --all -- --check` → exit `0`.
  - **Cierre de Fase 2 (2026-11-14):** Las 12 tareas de Fase 2 (`2.1.1`–`2.4.1`) completadas:
    - Obligatorios cerrados: `sw-ssh-agent/src/lib.rs` (`2.2.1`), `sw-vault/src/lib.rs` (`2.2.2`, 1.375 → 18 pre-tests + 4 módulos), `sw-bitwarden-api/src/lib.rs` (`2.2.3`, 1.004 → 35 pre-tests + 3 módulos), tests de caracterización (`2.2.4`).
    - Zona de alarma/cohesión cerrados: `sw-config/src/lib.rs` (`2.3.1`, 701 → 27 pre-tests + 4 módulos + `tests.rs`), `sw-bitwarden-api/src/websocket.rs` (`2.3.2`, 532 → 17 pre-`#[cfg(test)]` + 3 submódulos), `sw-systemauth/src/lib.rs` (`2.3.3`, 406 → 11 pre-`#[cfg(test)]` + `session.rs`/`process.rs`/`biometrics.rs` + `tests.rs`).

---

## 5. Fase 3 — Frontend tipado y moderno

**Objetivo de fase:** cumplir §5.1, §5.2, §5.3, §5.4, §5.5, §5.6, §5.7 y §5.8 de la guía.

### 3.1. Contrato IPC tipado

- [x] **3.1.1 — Definir DTOs en `sw-ipc`**
  - `AgentStatus { locked, has_pin, logged_in, pin_cached, pin_cached_remaining_secs, version }`.
  - `LoginSummary { id, name, username }`.
  - `LoginDetail { id, name, username, password, totp }`.
  - `SyncResult { status, total, logins, ssh_keys, notes, cards, identities }`.
  - `SshKeySummary { id, name, fingerprint, public_key, key_type }`.
  - `ConfigView { api_url, identity_url, notifications_url, danger_accept_invalid_certs }`.
  - `PinChangeResult { updated, status }`.
  - Verificación: `cargo check -p sw-ipc`.

- [x] **3.1.2 — Tipar `Response` por operación**
  - Sustituido `Response::Ok(serde_json::Value)` por `Response::Ok(ResponseData)` con enum `#[serde(untagged)]`.
  - Verificación: `rg -n "serde_json::Value" crates/sw-ipc/src/lib.rs` vacío (`0`).

- [x] **3.1.3 — Tipar `Request`**
  - Sustituido `SyncData(serde_json::Value)` y `ReloadVault(serde_json::Value)` por `SyncData(SyncPayload)` y `ReloadVault(SyncPayload)` (y añadido `GetConfig` / `SetConfig(ConfigView)`).
  - Verificación: `cargo test -p sw-ipc`.

- [x] **3.1.4 — Handlers devuelven DTOs**
  - `handle_list_logins` devuelve `Vec<LoginSummary>`.
  - `handle_get_login` devuelve `LoginDetail`.
  - `handle_sync` devuelve `SyncResult`.
  - `handle_status` devuelve `AgentStatus`.
  - `handle_list_ssh_keys` devuelve `Vec<sw_ipc::dto::SshKeySummary>`, `handle_pin_set`/`handle_pin_update` devuelven `PinChangeResult`, `handle_get_config`/`handle_set_config` devuelven `ConfigView`.
  - Actualizado `sw-client::call_ok`/`send_ok` a genéricos `<T: DeserializeOwned>` y cerrados **DT-33** y **DT-34**.
  - Verificación: `rg -c "serde_json::json!" crates/sw-agent/src/handlers crates/sw-agent/src/lib.rs` → `0`.

- [x] **3.1.5 — Tests de contrato**
  - Serialización/deserialización de cada DTO y `GetConfig`/`SetConfig` (`test_contrato_*` en `sw-ipc` y `sw-agent`).
  - Test de compatibilidad con el formato JSON actual.
  - Verificación: `cargo test -p sw-ipc -p sw-agent`.

### 3.2. Generación de TypeScript con `ts-rs`

- [x] **3.2.1 — Añadir `ts-rs` de forma opcional**
  - `[dependencies] ts-rs = { version = "10", optional = true }`.
  - Feature `ts = ["dep:ts-rs"]`.
  - Verificación: `cargo tree -p sw-ipc --no-default-features | rg ts-rs` vacío; con `--features ts` aparece `ts-rs v10.1.0`.

- [x] **3.2.2 — Derivar `TS` en los DTOs**
  - `#[cfg_attr(feature = "ts", derive(TS))]`.
  - `#[cfg_attr(feature = "ts", ts(export, export_to = "../../sw-gui/src/lib/types/generated/"))]`.
  - Verificación: `cargo test -p sw-ipc --features ts`.

- [x] **3.2.3 — Test de exportación**
  - Test `export_dto_ts_types` genera los 7 `.ts` en `crates/sw-gui/src/lib/types/generated/`.
  - Verificación: los archivos se crean y no contienen `any`.

- [x] **3.2.4 — Gate de tipos generados**
  - Añadido `scripts/check-generated-types.sh`: exporta con `--features ts`, verifica ausencia de `any` y falla con `diff -ru` si los tipos en `crates/sw-gui/src/lib/types/generated/` difieren o faltan (restaurando la copia previa).
  - Verificación: `clean_exit=0` y falla (`exit 1`) al modificar manualmente un `.ts`.

### 3.3. Comandos Tauri tipados

- [x] **3.3.1 — Tipar `get_agent_status`**
  - Devuelve `Result<AgentStatus, String>`.
  - Eliminados `payload["locked"].as_bool().unwrap_or(true)` y los fallbacks JSON.
  - Verificación: `rg -n "as_bool\(\)\.unwrap_or" crates/sw-gui/src-tauri/src/lib.rs` vacío (`0`).

- [x] **3.3.2 — Tipar el resto de comandos**
  - `list_logins -> Result<Vec<LoginSummary>, String>`.
  - `sync_vault -> Result<SyncResult, String>`.
  - `get_login -> Result<LoginDetail, String>`.
  - Verificación: `cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml` y `rg -c "serde_json::Value" crates/sw-gui/src-tauri/src/lib.rs` → `0`.

- [x] **3.3.3 — Añadir comandos que faltan**
  - `list_ssh_keys -> Result<Vec<SshKeySummary>, String>`.
  - `pin_set -> Result<PinChangeResult, String>`.
  - `pin_update -> Result<PinChangeResult, String>`.
  - `get_config -> Result<ConfigView, String>` y `set_config -> Result<ConfigView, String>` (con `Request::GetConfig`/`Request::SetConfig` y handlers en `sw-agent`).
  - Mantenidos `save_settings` / `load_settings`.
  - Verificación: `rg -n "#\[tauri::command\]" crates/sw-gui/src-tauri/src/lib.rs` lista los 15 comandos.

- [x] **3.3.4 — Usar la ruta centralizada**
  - `get_agent_client` usa `sw_config::default_socket_path()`.
  - Verificación: `rg -c "silverwarden\.sock" crates/sw-gui/src-tauri/src/lib.rs` vacío (`0`).

### 3.4. Gateway tipado

- [x] **3.4.1 — Crear `src/lib/api/agent.ts`**
  - Métodos: `getStatus`, `unlock`, `lock`, `sync`, `listLogins`, `getLogin`, `listSshKeys`, `importSshKey`, `newSshKey`, `deleteSshKey`, `pinSet`, `pinUpdate`, `getConfig`, `setConfig`, `copyToClipboard`, `setMenuState`, `saveSettings`, `loadSettings` (18 métodos en total).
  - Tipos importados desde `types/generated`.
  - Verificación: `pnpm --dir crates/sw-gui check`.

- [x] **3.4.2 — Refactorizar consumidores**
  - `routes/+page.svelte`.
  - `routes/vault/+page.svelte`.
  - `routes/login/+page.svelte`.
  - `lib/state/vault.svelte.ts`.
  - `lib/design/theme.svelte.ts`.
  - Verificación: `rg -n "\binvoke\b" crates/sw-gui/src/` solo devuelve `src/lib/api/agent.ts`.

- [x] **3.4.3 — Eliminar interfaces duplicadas**
  - `LoginItem`, `LoginDetail` y `AgentStatus` dejan de estar definidos localmente y usan `types/generated`.
  - Verificación: `rg -n "interface LoginItem|interface LoginDetail|interface AgentStatus" crates/sw-gui/src/` devuelve 0 resultados.

### 3.5. Máquina de estados finita

- [x] **3.5.1 — Modelar la unión discriminada**
  - Estados: `disconnected`, `needs_setup`, `logged_out`, `locked`, `unlocking`, `unlocked`, `syncing`, `error`.
  - `unlocked` y `syncing` llevan `logins: LoginSummary[]`.
  - `error` lleva `message: string`.
  - Verificación: `pnpm --dir crates/sw-gui check`.

- [x] **3.5.2 — Eliminar los booleanos**
  - Borrar `isLoading`, `isSyncing`, `isLocking`, `error`.
  - Verificación: `rg -n "isLoading|isSyncing|isLocking" crates/sw-gui/src/routes crates/sw-gui/src/lib/state/vault.svelte.ts` vacío.

- [x] **3.5.3 — Definir transiciones y guards**
  - `disconnected → locked` al conectar.
  - `locked → unlocking → unlocked` al desbloquear.
  - `unlocked → syncing → unlocked` al sincronizar.
  - `cualquiera → error` con mensaje.
  - `cualquiera → disconnected` al perder el socket.
  - Verificación: tabla `TRANSITIONS` y funciones `canTransition` / `transitionStatus` / `classifyAgentError` documentadas en `src/lib/state/transitions.ts`.

- [x] **3.5.4 — Tests de transiciones con Vitest**
  - Tests para todas las transiciones válidas e inválidas, invariantes, `statusFromAgent` y `classifyAgentError`.
  - Verificación: `pnpm --dir crates/sw-gui test`.

- [x] **3.5.5 — Adaptar la UI**
  - Las vistas (`+layout`, `+page`, `login`, `setup`, `vault`) reaccionan a `vaultState.status.state`.
  - Verificación: `pnpm --dir crates/sw-gui build`.

### 3.6. Vistas de SSH y configuración

- [x] **3.6.1 — Vista/tab de claves SSH**
  - Lista `SshKeySummary` en `src/routes/ssh/+page.svelte`.
  - Acciones: importar (`importSshKey`), crear (`newSshKey`), borrar (`deleteSshKey` con `<dialog>` nativo) y copiar huella/clave pública.
  - Verificación: `pnpm --dir crates/sw-gui check`.

- [x] **3.6.2 — Vista de configuración**
  - URL de API, URL de identidad, notificaciones, flag TLS y cambio/creación de PIN en `src/routes/settings/+page.svelte`.
  - Usa `getStatus`/`getConfig`/`setConfig`/`pinSet`/`pinUpdate`.
  - Verificación: `pnpm --dir crates/sw-gui check`.

- [x] **3.6.3 — Cinco estados de UI en cada vista**
  - Carga (skeleton), vacío, error, éxito, sin conexión en las 6 rutas (`/`, `/login`, `/setup`, `/vault`, `/ssh`, `/settings`).
  - Verificación: revisión y smoke E2E.

### 3.7. Calidad de frontend

- [x] **3.7.1 — Añadir Vitest**
  - `vitest`, `@testing-library/svelte` y `jsdom` en `devDependencies`.
  - Script `test` en `package.json`.
  - Verificación: `pnpm --dir crates/sw-gui test` ejecuta los tests de FSM (6/6 en verde).

- [x] **3.7.2 — CSP estricta**
  - `tauri.conf.json`: `"csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src ipc: http://ipc.localhost"` y `"devCsp": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src ipc: http://ipc.localhost http://localhost:5173 ws://localhost:5173"`.
  - CSP de producción sin `'unsafe-inline'` en `script-src`: Tauri hashea los scripts inline del `frontendDist` en compilación e inyecta los hashes, por lo que `'unsafe-inline'` era ignorado. `devCsp` conserva `'unsafe-inline'` y `'unsafe-eval'` para Vite HMR. Verificado con `tauri dev` y `tauri build`.

- [x] **3.7.3 — Accesibilidad**
  - Contraste ≥4.5:1 en los 3 temas (claro y oscuro).
  - Foco visible (`:focus-visible`).
  - `aria-label` constante y `aria-pressed` en botones toggle/icono.
  - Navegación por teclado, landmarks semánticos y jerarquía de encabezados `<h1>`–`<h2>`.
  - Texto mínimo `0.875rem` (`--font-size-sm`).
  - Verificación: revisión y `svelte-check`.

- [x] **3.7.4 — Design tokens**
  - Cero colores hardcodeados fuera de `src/lib/design/themes/`.
  - `color-scheme` declarado en `app.html`, `tokens.css` y temas claro/oscuro validados.
  - Verificación: `rg -n "#[0-9a-fA-F]{3,6}\b" crates/sw-gui/src/` solo devuelve `src/lib/design/themes/*.css`.

- [x] **3.7.5 — Smoke E2E de arranque**
  - `@playwright/test` en `playwright.config.ts` y `e2e/smoke.spec.ts` cubriendo `/`, `/login`, `/setup`, `/vault`, `/ssh` y `/settings`.
  - Verificación: `pnpm --dir crates/sw-gui test:e2e`.

---

## 6. Fase 4 — Tooling, gates y CI

**Objetivo de fase:** que ninguna violación vuelva a entrar (P10 y §8.1).

### 4.1. Scripts

- [x] **4.1.1 — `scripts/check-file-size.sh`**
  - Mide líneas de producción.
  - Falla >800; avisa 500-800.
  - Verificación: caso de prueba con 801 líneas falla.
  - **Evidencia (2026-12-01):** `./scripts/check-file-size.sh` → `exit 0`, `73` archivos medidos, `0` violaciones (`5` avisos ≤ 777 líneas).

- [x] **4.1.2 — `scripts/coverage-production.py`**
  - `cargo llvm-cov`.
  - Excluye tests (`tests.rs`, `*_tests.rs`, `tests/`, `fuzz/`) filtrando únicamente rutas relativas con prefijo `crates/` respecto a la raíz del repo (sin depender de `os.path.exists` sobre rutas absolutas), e imprime `Entradas ignoradas por ruta no válida: N`.
  - Ejecuta `cargo llvm-cov clean --workspace` por defecto (`--clean`, desactivable con `--reuse` o `--no-clean`) y valida reproducibilidad con tolerancia de `0.01 %` (exit `3` si la medición no es determinista).
  - Falla <90% (exit `1`; exit `2` si falta `cargo-llvm-cov`).
  - Verificación: ejecución local limpia y repetida con el repo actual.
  - **Evidencia (2026-12-01):** `python3 ./scripts/coverage-production.py` → `exit 0`, cobertura de producción **`91.37%`** (umbral `90.00%`), `Entradas ignoradas por ruta no válida: 0`.

- [x] **4.1.3 — `scripts/check-generated-types.sh`**
  - Ejecuta `cargo test -p sw-ipc --features ts`.
  - Comprueba `git diff --exit-code` sobre `sw-gui/src/lib/types/generated/`.
  - Verificación: tipos desactualizados fallan.
  - **Evidencia (2026-12-01):** `./scripts/check-generated-types.sh` → `exit 0`, `7` archivos TS actualizados y sin `any`.

### 4.2. CI

- [x] **4.2.1 — Job `backend`**
  - `cargo fmt --all -- --check`.
  - `cargo clippy --workspace --all-targets -- -D warnings`.
  - `cargo test --workspace`.
  - Verificación: el job está en verde en un PR limpio.
  - **Evidencia (2026-12-04, re-verificada):** verificado localmente (`fmt`: `exit 0`; `clippy`: `exit 0`, 0 warnings; `test --workspace`: `573 passed; 0 failed; 5 ignored`); pendiente corrida en GitHub Actions.

- [x] **4.2.2 — Job `coverage`**
  - Instalar `cargo-llvm-cov` y `llvm-tools-preview`.
  - `python3 ./scripts/coverage-production.py`.
  - El script ya no depende del estado previo de `target/` ni de rutas absolutas locales: limpia `target/` por defecto (`cargo llvm-cov clean --workspace`), filtra por prefijo relativo `crates/` y comprueba reproducibilidad (`±0.01 %`). En CI se ejecutará siempre con `target/` limpio.
  - Verificación: el job publica el porcentaje, exige `Entradas ignoradas por ruta no válida: 0` y falla por debajo de 90 %.
  - **Evidencia (2026-12-01):** verificado localmente (`coverage-production.py`: `91.37%`, `Entradas ignoradas por ruta no válida: 0`); pendiente corrida en GitHub Actions.

- [x] **4.2.3 — Job `audit`**
  - Instalar `cargo-audit`.
  - `cargo audit` con `.cargo/audit.toml`.
  - Documentar las excepciones vigentes (RUSTSEC-2023-0071, RUSTSEC-2024-0370, RUSTSEC-2024-0429, RUSTSEC-2026-0370/0371/0372, RUSTSEC-2026-0387).
  - Verificación: el job está en verde con las excepciones documentadas y falla con una vulnerabilidad nueva.
  - **Evidencia (2026-12-04, re-verificada):** verificado localmente (`cargo audit`: `exit 0`, 0 vulnerabilidades, 468 dependencias; `url 2.5.9` cierra `RUSTSEC-2026-0592` y `curve25519-dalek 5.1.0` cierra `RUSTSEC-2026-0620`; quedan 2 warnings permitidos: `chrono 0.4.45` unmaintained `RUSTSEC-2026-0543` y `pin-project-lite 0.2.17` yanked, ambos sin parche disponible); pendiente corrida en GitHub Actions.

- [x] **4.2.4 — Job `size`**
  - `./scripts/check-file-size.sh`.
  - Verificación: el job falla con un archivo de producción de 801 líneas.
  - **Evidencia (2026-12-01):** verificado localmente (`check-file-size.sh`: `exit 0`, 0 violaciones, 73 archivos); pendiente corrida en GitHub Actions.

- [x] **4.2.5 — Job `gui`**
  - `pnpm --dir crates/sw-gui install --frozen-lockfile`.
  - `pnpm --dir crates/sw-gui check`.
  - `pnpm --dir crates/sw-gui test`.
  - `pnpm --dir crates/sw-gui build`.
  - `cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml --locked`.
  - Verificación: el job está en verde en un PR limpio.
  - **Evidencia (2026-12-04, re-verificada):** verificado localmente (`pnpm install --frozen-lockfile`, `check`: 0 errors / 0 warnings, `test`: 6 passed, `build`: `exit 0` + `cargo check` Tauri `--locked`: `exit 0`); pendiente corrida en GitHub Actions.

- [x] **4.2.6 — Limpiar comandos del workspace**
  - Quitar `--exclude sw-gui` de `cargo clippy` y `cargo test`: `sw-gui` ya está fuera del workspace y Cargo solo emite un warning.
  - Verificación: `cargo clippy --workspace --all-targets -- -D warnings` sin warnings de exclusión.
  - **Evidencia (2026-12-01):** verificado localmente (`cargo clippy --workspace --all-targets -- -D warnings` sin warnings de exclusión; `.github/workflows/ci.yml` sin `--exclude sw-gui`).

- [ ] **4.2.7 — Verificación de CI**
  - Un PR con un archivo de 801 líneas falla en `size`.
  - Un PR con un tipo TS desactualizado falla en `gui`.
  - Un PR con una vulnerabilidad no ignorada falla en `audit`.
  - DoD: los cinco jobs (`backend`, `coverage`, `audit`, `size`, `gui`) son obligatorios para mergear.
  - **Estado (2026-12-04):** el workflow dispara en `push` y `pull_request` contra `main` y `develop`; los 5 jobs (`backend`, `coverage`, `audit`, `size`, `gui`) existen. Pendiente push/PR real y configurar en GitHub la protección de `main`/`develop` para exigir los 5 jobs antes de mergear.

---

## 7. Fase 5 — Documentación y ADRs

### 5.1. ADRs

- [x] **5.1.1 — `docs/adr/adr-0001-typed-ipc-contract.md`**
  - Contrato `Request`/`Response`, DTOs y eliminación de `serde_json::Value`.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-03):** creado `docs/adr/adr-0001-typed-ipc-contract.md` con formato §11.1 (`Contexto`, `Decisión`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); verificados `cargo test -p sw-ipc` (`12 passed`), `./scripts/check-generated-types.sh` (`OK`, 7 archivos TS) y `0` coincidencias de `serde_json::Value`/`serde_json::json!` en la frontera IPC/handlers/Tauri.

- [x] **5.1.2 — `docs/adr/adr-0002-sw-client-facade.md`**
  - `sw-client` como fachada de conexión, no como dueño de rutas.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-03):** creado `docs/adr/adr-0002-sw-client-facade.md` con formato §11.1 (`Contexto`, `Decisión`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); verificados `cargo test -p sw-client` (`18 passed; 0 failed`), `0` usos de `serde_json::Value` en producción de `crates/sw-client/src/lib.rs` (1 uso en `mod tests` L335) y consumidores en `sw-cli` y `sw-gui/src-tauri`.

- [x] **5.1.3 — `docs/adr/adr-0003-agent-error-taxonomy.md`**
  - `AgentError`/`ClientError` y códigos estables.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-04):** creado `docs/adr/adr-0003-agent-error-taxonomy.md` con formato §11.1 (`Contexto`, `Decisión`, tabla completa de 10 variantes `AgentError` → código IPC → `ClientError`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); verificados `grep -rn "Response::Error" crates/sw-agent/src crates/sw-client/src` y `cargo test -p sw-agent -p sw-client` (`sw-agent`: `94 passed`, `2 ignored` manuales; `sw-client`: `18 passed`).

- [x] **5.1.4 — `docs/adr/adr-0004-clock-port-and-tests.md`**
  - `Clock`, `FakeClock` y separación entre tiempo y sincronización.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-04):** creado `docs/adr/adr-0004-clock-port-and-tests.md` con formato §11.1 (`Contexto`, `Decisión`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); verificados `grep -rn "FakeClock\|SystemClock\|trait Clock" crates/sw-agent/src`, `rg -n "std::thread::sleep|tokio::time::sleep" crates/sw-agent/src` (`0` sleeps de TTL) y `cargo test -p sw-agent` (`94 passed; 0 failed`, `2 ignored` manuales).

- [x] **5.1.5 — `docs/adr/adr-0005-agent-state-decomposition.md`**
  - `AgentState` en 3 sub-contextos.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-04):** creado `docs/adr/adr-0005-agent-state-decomposition.md` con formato §11.1 (`Contexto`, `Decisión`, tabla de responsabilidades y campos reales de `SecurityContext`/`SessionContext`/`DaemonServices` y métodos de `AgentState`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); verificados `grep -rn "SecurityContext\|SessionContext\|DaemonServices" crates/sw-agent/src/state/state.rs` y `cargo test -p sw-agent` (`94 passed; 0 failed`, `2 ignored` manuales).

- [x] **5.1.6 — `docs/adr/adr-0006-frontend-gateway-and-fsm.md`**
  - Gateway, `ts-rs` y FSM.
  - Verificación: el archivo existe y sigue el formato de §11.1.
  - **Evidencia (2026-12-04):** creado `docs/adr/adr-0006-frontend-gateway-and-fsm.md` con formato §11.1 (`Contexto`, `Decisión`, `Alternativas consideradas`, `Consecuencias`, `Verificación`, `Revisión`); documenta `ts-rs` (`crates/sw-ipc` feature `ts` → `crates/sw-gui/src/lib/types/generated/`), el gateway `crates/sw-gui/src/lib/api/agent.ts` (18 métodos) y la FSM `VaultStatus` (`lib/state/{types,transitions,vault.svelte}.ts`); verificados `./scripts/check-generated-types.sh` (`OK`, 7 archivos TS), `pnpm --dir crates/sw-gui check` (0 errores/0 warnings) y `pnpm --dir crates/sw-gui test` (`6 passed`).

- [x] **5.1.7 — `docs/adr/adr-0007-vault-agent-ownership.md`**
  - **Estado real (2026-11-13):** existe desde `ca6a0ea`, con las 5 secciones del formato.
  - Un solo `VaultAgentServer` por proceso y ubicación neutral del tipo.
  - Verificación: el archivo existe y sigue el formato de §11.1.

- [x] **5.1.8 — `docs/adr/adr-0008-daemon-entrypoint-and-paths.md`**
  - **Estado real (2026-11-14):** existe desde 1.5.4, con las 5 secciones del formato (Contexto, Decisión, Alternativas Descartadas, Consecuencias y Grafo, Fecha de Revisión) y la cita de `cargo tree -p sw-cli | rg sw-agent`.
  - Quién arranca el daemon y dónde vive `default_socket_path`.
  - Verificación: el archivo existe y sigue el formato de §11.1.

- [x] **5.1.9 — Verificación**
  - Cada ADR sigue el formato de la guía §11.1: contexto, decisión, alternativas, consecuencias, fecha de revisión.
  - **Evidencia (2026-12-04):** `docs/adr/` contiene 9 ADRs (`adr-0001`…`adr-0009`). Los ADR-0001…0006 y 0009 usan `Contexto`/`Decisión`/`Alternativas consideradas`/`Consecuencias`/`Verificación`/`Revisión`; los ADR-0007 y 0008 usan la variante numerada equivalente (`Contexto`, `Decisión`, `Alternativas Descartadas`, `Consecuencias y Grafo`, `Fecha de Revisión`). Ninguno carece de contexto, decisión, alternativas, consecuencias ni fecha de revisión.

### 5.2. README público

- [x] **5.2.1 — Prerrequisitos**
  - Rust, Node, `webkit2gtk-4.1`, `pnpm`.
  - Verificación: las versiones mínimas están documentadas y comprobadas con `rustc --version`, `node --version` y `pnpm --version`.
  - **Evidencia (2026-12-04):** `README.md` documenta Rust `>= 1.80` (`rustc 1.100.1`/`cargo 1.100.1`), Node `>= 20` (`v22.22.3`), pnpm `>= 9` (`12.25.1`), `webkit2gtk-4.1`, `cargo-llvm-cov`, `cargo-audit` y Docker Compose.

- [x] **5.2.2 — Docker Compose**
  - Crear `docker-compose.yml` con Vaultwarden + Caddy y TLS local.
  - Documentar cómo levantarlo.
  - Verificación: `docker compose up -d` levanta ambos servicios y el healthcheck responde.
  - **Evidencia (2026-12-04):** creados `docker-compose.yml` (Vaultwarden `1.35.1` + Caddy `2.10-alpine`, volúmenes y healthchecks) y `docker/Caddyfile` (`tls internal` + `reverse_proxy vaultwarden:80`). `docker compose config` → `exit 0`; `docker compose up -d` → `exit 0`; `docker compose ps` → `vaultwarden` y `caddy` en `healthy`; `curl -ksS https://localhost/alive` → `HTTP 200`. Contenedores retirados con `docker compose down` tras la verificación.

- [x] **5.2.3 — Comandos**
  - Build, tests, `silverwarden agent start`, GUI.
  - No documentar `cargo run -p sw-agent` como daemon: `crates/sw-agent/src/main.rs` crea el daemon y termina.
  - Verificación: un usuario limpio puede seguirlo sin pasos ocultos.
  - **Evidencia (2026-12-04):** `README.md` documenta `cargo build --release`, `cargo run -p sw-cli -- agent start`, `./target/release/silverwarden agent start`, `status`/`login`/`unlock`/`migrate`, la GUI (`pnpm --dir crates/sw-gui tauri dev`) y advierte explícitamente que `cargo run -p sw-agent` no es el entrypoint de larga duración.

- [x] **5.2.4 — Sin secretos ni rutas absolutas**
  - `grep -n "/home/" README.md` vacío.
  - `grep -n "password\|token" README.md` solo en ejemplos ficticios.
  - Verificación: los dos greps anteriores no encuentran rutas reales ni secretos.
  - **Evidencia (2026-12-04):** `grep -n "/home/" README.md` → sin coincidencias; `grep -ni "password\|token\|secret" README.md` → sin coincidencias (los ejemplos usan `usuario@example.com` y el PIN se pide de forma interactiva, nunca se escribe en el README).

- [x] **5.2.5 — Actualizar el árbol de crates**
  - Añadir `sw-client`.
  - Corregir `~/.goldwarden.sock` → `~/.silverwarden.sock`.
  - Verificación: `grep -n "sw-client" README.md` y `grep -n "silverwarden.sock" README.md` aparecen.
  - **Evidencia (2026-12-04):** `grep -n "sw-client" README.md` → `línea 33` (árbol de crates); `grep -n "silverwarden.sock" README.md` → `líneas 28 y 103`. El árbol incluye además `sw-vault-agent`, y los sockets SSH usan `~/.silverwarden-ssh-agent.sock`.

- [x] **5.2.6 — Verificación**
  - README reproducible en una máquina limpia.
  - **Evidencia (2026-12-04):** todos los comandos documentados se ejecutaron en este checkout con el resultado indicado (`cargo build`/`test`/`clippy`/`fmt`, `check-file-size.sh`, `check-generated-types.sh`, `coverage-production.py`, `cargo audit`, `pnpm check/test/build`, `cargo check` Tauri y `docker compose up -d`). No se dispone de una VM limpia en esta sesión; la reproducibilidad se limita a los prerrequisitos y comandos documentados.

---

## 8. Definition of Done

### 8.1. DoD por tarea (§8.5)

Toda tarea, antes de marcarse, cumple:

- [ ] Criterio de aceptación cumplido.
- [ ] Tests unitarios y de casos borde.
- [ ] Test de contrato si cruza una frontera.
- [ ] `cargo clippy` / `spotless` sin warnings.
- [ ] Cobertura de producción no baja.
- [ ] Documentación actualizada (ADR si aplica).
- [ ] Sin `TODO` sin issue.
- [ ] Verificado con salida real, adjunta al PR.

### 8.2. DoD global

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `./scripts/check-file-size.sh`
- [ ] `python3 ./scripts/coverage-production.py`
- [ ] `cargo audit`
- [ ] `pnpm --dir crates/sw-gui install --frozen-lockfile`
- [ ] `pnpm --dir crates/sw-gui check`
- [ ] `pnpm --dir crates/sw-gui test`
- [ ] `pnpm --dir crates/sw-gui build`
- [ ] `cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml --locked`
- [ ] `git diff --exit-code crates/sw-gui/src/lib/types/generated/`
- [ ] `git status --porcelain` vacío

### 8.3. Evidencia

- [ ] El PR incluye la salida de cada comando, no un resumen.
- [ ] Los jobs de CI enlazados están en verde.
- [ ] Las excepciones de `cargo audit` están justificadas y con fecha.

---

## 9. Deuda técnica: cierre o diferimiento

El plan **no** cierra toda la deuda funcional. `docs/deuda-tecnica.md` tiene 12 fichas abiertas (1 mitigada y 11 abiertas) y 24 cerradas tras la auditoría 2026-11-13, el cierre de Fase 2, el cierre de deuda rápida del 2026-11-14 y Fase 3 completa (§3.1–§3.7). Este plan cierra o difiere explícitamente cada una:

| DT    | Tema                                       | Disposición                                                        |
| ----- | ------------------------------------------ | ------------------------------------------------------------------ |
| DT-2  | FIDO2 stub                                 | Fuera de alcance (post-MVP)                                        |
| DT-5  | GUI Tauri                                  | **Cerrada** (2026-11-15, Fase 3 §3.1–§3.7)                         |
| DT-7  | `tokio` RUSTSEC-2026-0386                  | **Cerrada** (2026-11-14, `tokio 1.54.1`; `cargo audit` limpio)     |
| DT-12 | CLI SSH import/add (stub)                  | **Cerrada** (2026-11-14, IPC `ListSshKeys`/`ImportSshKey`/`NewSshKey`) |
| DT-13 | Claves SSH legacy                          | **Cerrada** (D-M5-3 + D49; soporte dual tipo 5 y SecureNote)       |
| DT-14 | CLI notas/tarjetas/identidades             | Fuera de alcance                                            |
| DT-15 | Pwned Passwords                            | Fuera de alcance                                            |
| DT-16 | SSH legacy SecureNote                      | Mitigada; se mantiene                                       |
| DT-19 | CLI no consulta `Status` antes de `Unlock` | **Cerrada** (2026-11-14, consulta `Status` / `pin_cached`)         |
| DT-20 | `PinCache` con sleep real                  | **Cerrada** en 1.1.4 (`FakeClock`)                          |
| DT-21 | XDG Portal                                 | Fuera de alcance                                            |
| DT-22 | systemd-logind manual                      | Fuera de alcance                                            |
| DT-24 | Tests D-Bus manuales                       | Fuera de alcance                                            |
| DT-25 | 2FA Email sin verificar                    | Fuera de alcance                                            |
| DT-26 | Listado paginado                           | Fuera de alcance                                            |
| DT-33 | `From<String>` con `contains()`            | **Cerrada** (2026-11-14, Fase 3.1.4)                               |
| DT-34 | `json!` en `dispatch_request`              | **Cerrada** (2026-11-14, Fase 3.1.4)                               |
| DT-35 | `try_current` en `with_vault_agent`        | **Cerrada** (2026-11-14, `VaultStore::try_load_sync_data`)         |
| DT-36 | `Clone` + `expect` (asimétrica)            | Post-M7                                                     |
| DT-37 | `Clone` + `expect` (simétrica)             | Post-M7                                                     |
| DT-38 | `cipher.key` duplicado ×5                  | **Cerrada** en Fase 2 (`resolve_cipher_key` en `decrypt.rs`) |
| DT-39 | Tests de `sw-cli` dependen de `$HOME`      | Post-M7                                                     |
| DT-40 | `rustix 1.1.5` RUSTSEC-2026-0486           | **Cerrada** (2026-11-14, `rustix 1.1.6`)                           |
| DT-41 | `async-executor` yanked                    | **Cerrada** (2026-11-14, `async-executor 1.14.1`)                  |
| DT-42 | 11 dependencias sin uso                    | **Cerrada** (2026-11-14)                                    |

- [x] **9.1 — Actualizar `docs/deuda-tecnica.md`** con la disposición y el cierre de ítems del plan.
  - **Estado (2026-11-15):** las 12 fichas abiertas (1 mitigada, 11 abiertas) y las 24 cerradas (`DT-5` cerrada en Fase 3b) están actualizadas en la tabla "Auditoría 2026-11-13" (quedan solo los issues externos de GitHub para los 11 diferidos fuera de alcance / post-M7).
- [x] **9.2 — Revisar el título/subtítulo** para que no prometa “cero deuda” funcional; el alcance es deuda arquitectónica.
- [x] **9.3 — Verificación:** ningún DT abierto queda sin disposición.

---

## 10. Orden de ejecución

1. **Fase 1** (1.1 → 1.5): primero el bug de los dos vaults y la composición única; después `Clock`, `AgentState` y rutas.
2. **Fase 2** (2.1 → 2.4): medición correcta, tests de caracterización y splits obligatorios.
3. **Fase 3** (3.1 → 3.7): DTOs y contrato antes que `ts-rs`; comandos Tauri antes que gateway; gateway antes que FSM.
4. **Fase 4** (4.1 → 4.2): scripts y CI al final, cuando ya hay algo que medir.
5. **Fase 5** (5.1 → 5.2): ADRs y README en paralelo, cerrando al final.
6. **Fase 9**: tabla de deuda y alcance.

**No se considera cerrado el plan hasta que 8.2 esté en verde en CI y 9.3 esté completo.**
