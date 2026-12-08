# ADR-0005 — Descomposición de `AgentState` en tres sub-contextos

**Fecha:** 2026-12-04
**Estado:** aceptado

## Contexto

`AgentState` (`crates/sw-agent/src/state/state.rs`) concentra el estado en memoria del daemon `sw-agent`: sesiones activas, estado de bloqueo, caché de PIN, anillo de claves, biometría, notificaciones, reloj, registro de actividad, configuración, `VaultAgentServer`, cliente API y canal de apagado.

Mantener esos 14 campos en una estructura plana dificultaba razonar sobre qué parte del estado pertenece a seguridad/criptografía, qué parte representa el ciclo de vida de la sesión y qué parte corresponde a servicios o persistencia del daemon. Además, al añadir puertos inyectables (`Clock`, `Notifier`, `Biometrics`, `config_directory`, `VaultAgentServer`), una estructura monolítica degradaba la cohesión y oscurecía las fronteras internas de responsabilidad.

## Decisión

1. **Descomponer `AgentState` en 3 sub-contextos cohesivos dentro de `crates/sw-agent/src/state/state.rs` (re-exportados en `crates/sw-agent/src/state/mod.rs` y `crates/sw-agent/src/lib.rs`):**
   - `AgentState` queda reducido a 3 campos públicos (`security: SecurityContext`, `session: SessionContext`, `services: DaemonServices`), con un máximo de 6 campos por sub-contexto.

### Responsabilidades y campos por contexto

| Sub-contexto | Campos reales (`crates/sw-agent/src/state/state.rs`) | Responsabilidad |
|---|---|---|
| `SecurityContext` (6 campos) | `biometrics: Arc<dyn sw_systemauth::Biometrics>`, `pin_cache: PinCache`, `keyring: Arc<tokio::sync::RwLock<sw_crypto::Keyring>>`, `notifier: Arc<dyn sw_notify::Notifier>`, `clock: Arc<dyn Clock>`, `last_activity: Arc<tokio::sync::RwLock<std::time::Instant>>` | Puertos y estado de seguridad: verificación biométrica, caché de clave derivada en RAM bloqueada (`PinCache` con su propio `Clock`), `Keyring` de organización/usuario, notificaciones D-Bus, reloj inyectable y marca temporal de última actividad |
| `SessionContext` (3 campos) | `sessions: SessionStore`, `is_locked: bool`, `has_pin: bool` | Estado efímero de autenticación y bloqueo de la sesión en curso (`is_locked` inicia en `true`; `has_pin` se deriva de `!config.config_key_hash.is_empty()`) |
| `DaemonServices` (5 campos) | `vault_agent: Arc<VaultAgentServer>`, `api_client: Option<Arc<sw_bitwarden_api::AuthenticatedClient>>`, `shutdown_sender: Option<tokio::sync::mpsc::Sender<()>>`, `config: ConfigFile`, `config_directory: Option<PathBuf>` | Colaboradores del daemon y persistencia: instancia compartida de `VaultAgentServer` (`ADR-0007`), cliente autenticado de Bitwarden, canal de apagado ordenado, configuración en memoria y directorio de configuración inyectable |

2. **Mantener la firma compuesta `&mut AgentState` en los handlers (`crates/sw-agent/src/handlers/{session,sync,vault}.rs` y `crates/sw-agent/src/lib.rs`):**
   - Operaciones como desbloqueo (`handle_unlock`), sincronización (`handle_sync`) o listado de logins (`handle_list_logins`) coordinan 2 o los 3 contextos a la vez. Los handlers reciben `&mut AgentState` (o `&AgentState`) y acceden explícitamente a `state.security`, `state.session` y `state.services`.

3. **Proveer constructores, helpers y *builders* inyectables en `AgentState` (`crates/sw-agent/src/state/state.rs`):**
   - **Constructores y carga:** `new(config, vault_agent)`, `load_or_default_with(vault_agent)`, `load_or_default_from_with(config_dir, vault_agent)`, más helpers de prueba `load_or_default()`, `load_or_default_from(config_dir)` y `impl Default`.
   - **Actividad y TTL:** `touch_activity(&self)`, `idle_duration(&self) -> Duration` e `idle_ttl(&self) -> Duration`.
   - ***Builders* de inyección:** `with_notifier`, `with_clock` (inyecta el mismo `Arc<dyn Clock>` en `security.clock` y en `security.pin_cache`), `with_biometrics`, `with_api_client`, `with_config_directory` y `with_vault_agent`.
   - **Resolución segura de rutas:** `config_path(&self) -> Option<PathBuf>` y `vault_path(&self) -> Option<PathBuf>`; bajo `#[cfg(test)]`, nunca consultan `$HOME` salvo que `services.config_directory` haya sido configurado explícitamente.

## Alternativas consideradas

| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Mantener `AgentState` plano con 14 campos | Sin prefijos `.security`/`.session`/`.services` en handlers | Baja cohesión; mezcla estado efímero de sesión, puertos de seguridad y servicios de infraestructura en una misma estructura | Dificulta mantenimiento y revisión de fronteras |
| Pasar sub-contextos individuales (`&mut SessionContext`, `&SecurityContext`, ...) a cada handler | Aislamiento estricto por parámetro | Handlers reales (`session.rs`, `sync.rs`, `vault.rs`) necesitan 2–3 contextos; multiplicaría firmas y préstamos divididos sin aportar beneficio | Sobre-fragmentación para operaciones transversales |
| `AgentState` compuesto por 3 sub-contextos (`SecurityContext`, `SessionContext`, `DaemonServices`) manteniendo `&mut AgentState` en handlers | Agrupación clara (≤6 campos por struct), `AgentState` con 3 campos, firmas estables y *builders* limpios para inyección en tests | Accesos ligeramente más verbosos (`state.security.*`, `state.session.*`, `state.services.*`) | Elegida |

## Consecuencias

**Positivas:**
- Cada sub-struct tiene entre 3 y 6 campos con una responsabilidad clara y `AgentState` queda en 3 campos.
- La testabilidad mejora de forma directa: cualquier test puede construir un `AgentState` aislado inyectando `FakeClock`, `MockNotifier`, `Biometrics` simulado, `AuthenticatedClient` mock, `VaultAgentServer` temporal y `config_directory` en `tempfile::tempdir()`, sin tocar `$HOME` (`test_regression_home_config_untouched`).
- El bloqueo de sesión o limpieza de seguridad (por ejemplo en `spawn_idle_monitor` o `handle_lock`) deja visualmente explícito qué toca `session` (`is_locked`, `sessions.wipe()`), qué toca `security` (`pin_cache.clear()`, `notifier`) y qué toca `services` (`vault_agent.lock()`).

**Negativas:**
- Los handlers y tests requieren navegar un nivel adicional (`state.security`, `state.session`, `state.services`).
- `AgentState::new` sigue instanciando `last_activity` con `std::time::Instant::now()` antes de un eventual `with_clock(...)`; por ello los tests con `FakeClock` llaman a `touch_activity().await` tras inyectar el reloj (`test_spawn_idle_monitor_locks_after_ttl`).

## Verificación

```bash
grep -rn "SecurityContext\|SessionContext\|DaemonServices" crates/sw-agent/src/state/state.rs | sed -n '1,40p'
cargo test -p sw-agent
```

Resultados verificados (2026-12-04):
- `grep -rn "SecurityContext\|SessionContext\|DaemonServices" crates/sw-agent/src/state/state.rs`: confirma la definición de los 3 sub-contextos y su composición dentro de `AgentState` (líneas 138, 149, 157, 168–170, 178, 186, 191).
- `cargo test -p sw-agent`: `94 passed; 0 failed` (`2 ignored` manuales: `manual_logind`, `manual_polkit`), incluyendo `test_agent_state_composition_with_fake_clock`, `test_agent_state_helpers_and_config_path_variants`, `test_agent_state_load_or_default_and_save_config` y `test_regression_home_config_untouched`.

## Revisión

2027-06-04 (o antes si alguno de los sub-contextos supera 6 campos o si `AgentState` incorpora nuevos puertos de infraestructura).
