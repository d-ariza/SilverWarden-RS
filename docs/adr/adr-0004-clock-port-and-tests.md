# ADR-0004 — Puerto `Clock`, `FakeClock` y separación entre tiempo y sincronización

**Fecha:** 2026-12-04
**Estado:** aceptado

## Contexto

El daemon `sw-agent` gestiona dos mecanismos críticos basados en el paso del tiempo:

1. **`PinCache` (`crates/sw-agent/src/state/state.rs`):** mantiene en memoria bloqueada (`MemLockedBuffer`) la clave derivada de configuración con un TTL deslizante (*sliding TTL*) que expira o se renueva en cada acceso.
2. **Bloqueo automático por inactividad (`AgentState::idle_duration` y `spawn_idle_monitor` en `crates/sw-agent/src/lib.rs`):** mide el tiempo transcurrido desde la última actividad IPC y bloquea la bóveda al alcanzar `idle_ttl_secs`.

Cuando la lógica de negocio leía directamente `Instant::now()` y los tests dependían de `sleep` reales (`tokio::time::sleep` o `std::thread::sleep`), aparecían dos problemas: pruebas de TTL lentas y no deterministas bajo carga de CI (deuda técnica DT-20) y mezcla conceptual entre **medir tiempo lógico** (expiraciones/TTLs) y **sincronizar tareas asíncronas** (esperar a que un socket o monitor complete un ciclo).

## Decisión

1. **Definir el puerto `Clock` y sus dos implementaciones en `crates/sw-agent/src/ports/clock.rs` (re-exportados desde `crates/sw-agent/src/ports/mod.rs` y `crates/sw-agent/src/lib.rs`):**
   - Trait del puerto:
     ```rust
     pub trait Clock: Send + Sync {
         fn now(&self) -> Instant;
     }
     ```
   - **`SystemClock` (producción):** implementación *zero-sized* (`new()`, `Default`, `Clone`, `Copy`) que delega en `std::time::Instant::now()`.
   - **`FakeClock` (tests):** almacena `Mutex<Instant>` con `new()`, `with_instant(Instant)`, `Default` y `advance(Duration)` para adelantar el reloj de forma instantánea y segura entre tareas.

2. **Inyectar `Arc<dyn Clock>` en `PinCache` y `AgentState` (`crates/sw-agent/src/state/state.rs`):**
   - `PinCache::with_clock(ttl, clock)` recibe el reloj inyectado (`PinCache::new(ttl)` mantiene `Arc::new(SystemClock)` por defecto) y usa `self.clock.now()` en `store`, `get` (renovación del TTL deslizante), `is_valid` y `remaining`.
   - `SecurityContext` (parte de `AgentState`) almacena `clock: Arc<dyn Clock>`.
   - `AgentState::touch_activity()` registra `self.security.clock.now()` en `last_activity`, y `AgentState::idle_duration()` calcula `self.security.clock.now().saturating_duration_since(*guard)`.
   - `AgentState::with_clock(self, clock)` propaga la misma instancia de reloj tanto a `self.security.clock` como a `self.security.pin_cache`, garantizando consistencia temporal en todo el estado del agente.

3. **Separar el control del tiempo lógico de la sincronización en tests:**
   - **Tiempo lógico (TTLs y expiraciones):** se avanza únicamente con `FakeClock::advance(Duration)` sin esperas reales (`test_pin_cache_expires_after_ttl`, `test_pin_cache_ttl_resets_on_get`, `test_agent_state_composition_with_fake_clock`, `test_spawn_idle_monitor_locks_after_ttl`).
   - **Sincronización de tareas y sockets:** se coordina explícitamente con canales `oneshot` (`ready_tx: Option<tokio::sync::oneshot::Sender<()>>` en `spawn_idle_monitor`) y el helper acotado `wait_until(desc, timeout, cond)` en `crates/sw-agent/src/tests.rs`, eliminando sleeps arbitrarios para sincronizar concurrencia.

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Usar `tokio::time::sleep` / `std::thread::sleep` con TTLs muy cortos en tests | Sin abstracción adicional en producción | Tests *flaky* bajo carga de CI (DT-20); impide probar TTLs realistas (minutos) en milisegundos | No garantiza determinismo ni velocidad |
| Usar `tokio::time::pause()` y `tokio::time::advance()` del runtime global | No requiere inyectar un trait en structs | Acopla el reloj de dominio síncrono (`PinCache`) al runtime de Tokio; requiere `start_paused = true` por test e interfiere con timeouts reales de I/O sobre sockets Unix | Mezcla reloj de dominio con temporizadores de runtime |
| Puerto `Clock` (`SystemClock` / `FakeClock`) inyectado por `Arc<dyn Clock>` + sincronización explícita (`oneshot` / `wait_until`) | Dominio desacoplado de Tokio, pruebas síncronas y asíncronas instantáneas y deterministas, separación clara entre tiempo y sincronización | Añade `Arc<dyn Clock>` en `PinCache` y `SecurityContext` y un `impl Debug for dyn Clock` | Elegida |

## Consecuencias

**Positivas:**
- La suite completa de `sw-agent` (`94` tests unitarios) se ejecuta en menos de un segundo de forma determinista y sin esperas de TTL (cierre de DT-20).
- Se eliminan los *sleeps* de expiración en `crates/sw-agent/src`; probar TTLs de 60 s o más es instantáneo mediante `FakeClock::advance`.
- La frontera entre tiempo de dominio (`Clock`) y sincronización de tareas (`ready_tx` / `wait_until`) queda explícita en el diseño y en la firma de `spawn_idle_monitor`.

**Negativas:**
- `PinCache` y `SecurityContext` cargan un puntero `Arc<dyn Clock>` (despacho dinámico mínimo y `impl Debug for dyn Clock` manual en `crates/sw-agent/src/state/state.rs`).
- `spawn_idle_monitor` sigue usando `tokio::time::interval(check_interval)` para planificar el sondeo periódico; en tests esto se mitiga combinando `FakeClock::advance` con `check_interval` breve y el canal `ready_tx` para esperar exactamente una iteración.

**Excepciones de `sleep` permitidas y acotadas en `crates/sw-agent/src`:**
- `crates/sw-agent/src/ports/clock.rs:70` (`std::thread::sleep(Duration::from_millis(5))` en `test_system_clock_advances`, que verifica el avance del reloj real del sistema).
- `crates/sw-agent/src/tests.rs:14` (`tokio::time::sleep(Duration::from_millis(10))` como intervalo interno de sondeo acotado por `tokio::time::timeout` dentro de `wait_until`).

## Verificación

```bash
grep -rn "FakeClock\|SystemClock\|trait Clock" crates/sw-agent/src
rg -n "std::thread::sleep|tokio::time::sleep" crates/sw-agent/src
cargo test -p sw-agent
```

Resultados verificados (2026-12-04):
- `grep -rn "FakeClock\|SystemClock\|trait Clock" crates/sw-agent/src`: confirma `pub trait Clock`, `SystemClock` y `FakeClock` en `crates/sw-agent/src/ports/clock.rs`, su inyección en `PinCache`/`AgentState` (`crates/sw-agent/src/state/state.rs`) y su uso en los tests de `crates/sw-agent/src/tests.rs`.
- `rg -n "std::thread::sleep|tokio::time::sleep" crates/sw-agent/src`: únicamente 2 coincidencias acotadas (`ports/clock.rs:70` y `tests.rs:14`), cero sleeps de TTL.
- `cargo test -p sw-agent`: `94 passed; 0 failed` (`2 ignored` manuales: `manual_logind`, `manual_polkit`), incluyendo `ports::clock::tests::{test_system_clock_advances, test_fake_clock_advance, test_fake_clock_default}`, `test_pin_cache_expires_after_ttl`, `test_pin_cache_ttl_resets_on_get`, `test_agent_state_composition_with_fake_clock` y `test_spawn_idle_monitor_locks_after_ttl`.

## Revisión

2027-06-04 (o antes si otro crate del workspace —como `sw-vault` o `sw-bitwarden-api`— requiere compartir `Clock`, en cuyo caso se evaluaría promover el puerto a un crate común).
