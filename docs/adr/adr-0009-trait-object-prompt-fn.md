# ADR-0009 — Trait object para prompt_fn en sw-cli

**Fecha:** 2026-12-01
**Estado:** aceptado

## Contexto
Las funciones `handle` de `config`, `login`, `sync`, `unlock`, `pin` y `setup_config_flow` eran genéricas sobre `P: FnMut(&str) -> Result<String, CliError>`. Cada test pasaba un closure distinto, generando ~105 monomorfizaciones por función. `llvm-cov` elegía una sola instanciación representativa, subestimando la cobertura (86.95% reportado vs ~89.1% real). Al cambiar a `&mut dyn FnMut`, `tokio::spawn` exigió `+ Send` porque el trait object no es `Send` por defecto.

## Decisión
Cambiar `P: FnMut` por `&mut (dyn FnMut(&str) -> Result<String, CliError> + Send)` en las 6 funciones. Elimina la monomorfización y permite medir la cobertura real. `+ Send` es necesario para `tokio::spawn`.

## Alternativas consideradas
| Alternativa | Pros | Contras | Motivo de descarte |
|---|---|---|---|
| Mantener genérico + añadir tests | Sin cambio de firma | No resuelve la distorsión de llvm-cov | No funciona: más tests = más instanciaciones, no más cobertura reportada |
| Wrapper con macro de unión | Sin cambio de firma | Complejo, no idiomático | Over-engineering |
| Trait object `&mut dyn FnMut` (sin Send) | Una sola copia | No compila con `tokio::spawn` | Insuficiente |
| Trait object `&mut (dyn FnMut + Send)` | Una sola copia, Send | Cambio de firma en 6 funciones | Elegida |

## Consecuencias
Positivas: cobertura real medible, código más simple (sin genérico), compatible con `tokio::spawn`.
Negativas: los 114 call sites en `crates/sw-cli/src/tests.rs` (`handle_command` ×104, `setup_config_flow` ×10) pasan `&mut` explícitamente.
Estado de implementación: **Fase B completada** (`handle_command`, `setup_config_flow` y los 5 handlers de comando migrados a `&mut (dyn FnMut(&str) -> Result<String, CliError> + Send)`; sin deuda pendiente).

## Verificación
```bash
cargo build -p sw-cli && cargo test -p sw-cli && cargo clippy -p sw-cli --all-targets -- -D warnings
```
Resultados verificados (2026-12-01):
- `cargo build -p sw-cli`: `exit 0`.
- `cargo test -p sw-cli`: `122 passed` (unitarios) + `10 passed` (integración), `0 failed`.
- `cargo clippy -p sw-cli --all-targets -- -D warnings`: `exit 0`, `0 warnings`.
- Cobertura de `sw-cli` (producción pura): **88.56%** (`875/988` líneas; `pin.rs` 100%, `unlock.rs` 100%, `login.rs` 90.37%, `main.rs` 87.65%, `config.rs` 86.81%).
- Impacto en workspace (`python3 ./scripts/coverage-production.py`): subió de **86.97%** a **88.86%** (+1.89 pp) tras Fases A+B, y a **91.37%** (+4.40 pp acumulados) tras añadir **60 tests** de comportamiento en C.1–C.4 (`14` `sw-client` + `18` `sw-bitwarden-api` + `16` `sw-agent` + `12` `sw-vault-agent`).

## Revisión
2026-12-15
