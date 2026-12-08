# silverWarden-rs

> **silverWarden-rs** es una reescritura completa en **Rust** (núcleo y CLI) y **Tauri + Svelte 5** (GUI) de Goldwarden, con paridad funcional 1:1, compatibilidad de formatos de almacenamiento on-disk, migración transparente y soporte de SSH agent.

## 🚀 Arquitectura del Workspace

El proyecto está organizado como un Cargo Workspace con separación estricta de responsabilidades:

```text
silverWarden-Rs/
├── Cargo.toml                  # Cargo Workspace raíz (sw-gui excluido del workspace)
├── LICENSE                     # GPL-3.0
├── README.md
├── docker-compose.yml          # Vaultwarden + Caddy con TLS local para desarrollo
├── docs/                       # Análisis, plan, ejecución, validación, ADRs y deuda técnica
│   ├── 01-analisis.md
│   ├── 02-plan.md              # Plan maestro (incluye el plan de cierre en §10)
│   ├── 03-ejecucion.md         # Evidencia real de ejecución
│   ├── 04-validacion.md
│   ├── 05-plan-cierre.md       # Anexo histórico del plan de cierre
│   ├── backlog.md              # Detalle humano de las HUs
│   ├── backlog.yaml            # Cola ejecutable en formato IA
│   ├── hu/                     # Spec de implementación por HU
│   ├── adr/
│   └── deuda-tecnica.md
└── crates/
    ├── sw-crypto/              # M1 — KDF (argon2id/pbkdf2), AES-CBC-256+HMAC, RSA, ChaCha20, memoria bloqueada
    ├── sw-config/              # M2 — Configuración, rutas y migración desde Goldwarden (Go)
    ├── sw-ipc/                 # M3 — Contrato IPC tipado (Request/Response + DTOs)
    ├── sw-systemauth/          # M3/M6 — CallingContext, peercred, sesiones y biometría
    ├── sw-agent/               # M3 — Daemon de fondo, socket Unix (~/.silverwarden.sock)
    ├── sw-vault/               # M4 — Modelos SyncData/Cipher y almacén en memoria
    ├── sw-bitwarden-api/       # M4 — Cliente Bitwarden REST + WebSockets (msgpack)
    ├── sw-vault-agent/         # M4 — Servidor de operaciones de bóveda compartido por el daemon
    ├── sw-ssh-agent/           # M5 — Servidor OpenSSH agent (~/.silverwarden-ssh-agent.sock)
    ├── sw-client/              # Fachada de conexión al daemon (usada por CLI y GUI)
    ├── sw-cli/                 # Binario principal de CLI (`silverwarden`)
    ├── sw-gui/                 # M7 — Interfaz gráfica Tauri v2 (Svelte 5 + TypeScript)
    ├── sw-notify/              # M6 — Abstracción de notificaciones (D-Bus)
    ├── sw-autotype/            # M8 — Motor de autotipo (post-MVP)
    └── sw-browserbiometrics/   # M9 — Puente de Native Messaging (post-MVP)
```

## 📋 Hoja de Ruta de Milestones (MVP)

- **M1 — Núcleo criptográfico (`sw-crypto`):** Memoria bloqueada (`mlock` + `MADV_DONTDUMP` + `zeroize`), `EncString`, KDF Bitwarden, derivación HKDF, AES-CBC-256+HMAC-SHA256, RSA-OAEP-SHA1, ChaCha20-Poly1305.
- **M2 — Configuración y Migración (`sw-config`):** Cifrado de configuración, compatibilidad directa con `goldwarden.json`, comando `silverwarden migrate` con copia de seguridad garantizada.
- **M3 — Agente e IPC (`sw-ipc`, `sw-agent`, `sw-systemauth`):** Daemon Unix socket con contexto de llamada (`SO_PEERCRED`), gestión de sesiones y CLI básico.
- **M4 — Vault y API Bitwarden (`sw-vault`, `sw-bitwarden-api`, `sw-vault-agent`):** Sincronización REST y notificaciones WebSockets, descifrado completo de ciphers y notas.
- **M5 — SSH Agent (`sw-ssh-agent`):** Soporte de claves OpenSSH en memoria, firma con flags (`rsa-sha2-256/512`), firma de commits Git (`SSHSIG`) y aprobaciones por sesión.
- **M6 — Notificaciones e inactividad (`sw-notify`):** Notificaciones D-Bus, bloqueo por TTL de inactividad y por `systemd-logind`.
- **M7 — GUI (`sw-gui`):** Cliente Tauri + Svelte 5 con gateway IPC tipado, máquina de estados y vistas de bóveda, SSH y configuración.

## 🌿 Flujo de ramas

- **`main`**: rama estable. Es la que descargan los usuarios; solo recibe merges de `develop` y se etiqueta con versiones (`vX.Y.Z`).
- **`develop`**: integración. Todas las ramas de trabajo y los PRs van aquí.
- **`feature/*`**: ramas cortas por tarea, abiertas contra `develop`.
- **Los tests viven en todas las ramas.** En Rust, los módulos `#[cfg(test)]` y `crates/*/tests/` no se compilan en el binario de release, así que `main` ya entrega código de producción “limpio” sin necesidad de borrar tests.
- El CI (`.github/workflows/ci.yml`) corre en `push` y `pull_request` contra `main` y `develop`.

Flujo típico:

```bash
git checkout develop
git checkout -b feature/mi-cambio
# ... cambios y tests ...
git push -u origin feature/mi-cambio
# PR feature/mi-cambio -> develop
# Cuando develop está verde: PR develop -> main y tag vX.Y.Z
```

> Recomendado: proteger `main` y `develop` en GitHub para exigir los jobs `backend`, `coverage`, `audit`, `size` y `gui` antes de mergear.

## 🛠️ Requisitos de Desarrollo

Versiones verificadas en el repositorio (2026-12-04):

- Rust `>= 1.80` (`rustc 1.100.1`, `cargo 1.100.1`)
- Node.js `>= 20` (`v22.22.3`)
- pnpm `>= 9` (`12.25.1`)
- `webkit2gtk-4.1` (Linux, necesario para compilar la GUI Tauri)
- `cargo-llvm-cov` (`cargo install cargo-llvm-cov` y `rustup component add llvm-tools-preview`)
- `cargo-audit` (`cargo install cargo-audit`)
- Docker + Docker Compose (solo para el servidor Vaultwarden local)

## 🔨 Compilación y ejecución

```bash
# Compilar todo el workspace (sin la GUI)
cargo build --release

# Arrancar el daemon en primer plano (entrypoint soportado)
cargo run -p sw-cli -- agent start

# Ver el estado del daemon y de la bóveda
cargo run -p sw-cli -- status

# Iniciar sesión y desbloquear (el PIN se pide de forma interactiva)
cargo run -p sw-cli -- login --email usuario@example.com --server https://localhost
cargo run -p sw-cli -- unlock
```

El binario resultante se llama `silverwarden`:

```bash
./target/release/silverwarden agent start
```

> `crates/sw-agent/src/main.rs` crea el daemon y termina; no es el entrypoint de larga duración. Usa siempre `silverwarden agent start` (o `cargo run -p sw-cli -- agent start`).

### GUI (Tauri + Svelte 5)

```bash
pnpm --dir crates/sw-gui install --frozen-lockfile
pnpm --dir crates/sw-gui tauri dev
```

La GUI está **excluida del Cargo Workspace** y se compila con su propio `Cargo.toml` en `crates/sw-gui/src-tauri/`.

## ⚙️ Configuración y rutas

| Elemento | Ruta por defecto |
|---|---|
| Configuración | `~/.config/goldwarden/goldwarden.json` |
| Configuración legacy (migrable) | `~/.config/goldwarden.json` |
| Socket del daemon | `~/.silverwarden.sock` |
| Socket del SSH agent | `~/.silverwarden-ssh-agent.sock` |

La configuración mantiene el formato de Goldwarden para permitir la migración transparente:

```bash
cargo run -p sw-cli -- migrate
```

## 🐳 Servidor Vaultwarden local

El repositorio incluye un `docker-compose.yml` con Vaultwarden detrás de Caddy y TLS local:

```bash
docker compose up -d
docker compose ps          # ambos servicios deben estar "healthy"
curl -k https://localhost/alive
```

- Vaultwarden queda accesible en `https://localhost`.
- Caddy usa una CA interna (`tls internal`), por lo que el cliente debe aceptar el certificado autofirmado (`silverwarden --insecure ...`) o confiar en la CA de Caddy.
- Los datos persisten en los volúmenes `vaultwarden-data`, `caddy-data` y `caddy-config`.
- Para detener y limpiar: `docker compose down` (añade `-v` para borrar los volúmenes).

## 🧪 Pruebas y Control de Calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/check-file-size.sh
./scripts/check-generated-types.sh
python3 ./scripts/coverage-production.py
cargo audit

pnpm --dir crates/sw-gui install --frozen-lockfile
pnpm --dir crates/sw-gui check
pnpm --dir crates/sw-gui test
pnpm --dir crates/sw-gui build
cargo check --manifest-path crates/sw-gui/src-tauri/Cargo.toml --locked
```

La cobertura de producción se mide solo sobre código de `crates/` (excluyendo tests y `fuzz/`) y exige un mínimo del **90 %**.

## 📚 Documentación

| Documento | Para qué |
|---|---|
| [`docs/02-plan.md`](docs/02-plan.md) | Plan maestro: alcance, arquitectura, milestones y plan de cierre (§10) |
| [`docs/backlog.md`](docs/backlog.md) | Detalle humano de las HUs y reglas de cierre |
| [`docs/backlog.yaml`](docs/backlog.yaml) | Cola ejecutable en formato IA (orden, archivos, pasos, verificación, DoD) |
| [`docs/hu/`](docs/hu/) | Spec de implementación por HU |
| [`docs/03-ejecucion.md`](docs/03-ejecucion.md) | Evidencia real: comandos ejecutados y su salida |
| [`docs/04-validacion.md`](docs/04-validacion.md) | Validación por milestone y gates |
| [`docs/adr/`](docs/adr/) | Decisiones arquitectónicas |
| [`docs/deuda-tecnica.md`](docs/deuda-tecnica.md) | Fichas de deuda y su disposición |

## 📄 Licencia

GPL-3.0. Consulta [`LICENSE`](LICENSE).
