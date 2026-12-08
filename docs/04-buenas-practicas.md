# Guía de Buenas Prácticas de Ingeniería

**Versión:** 1.1
**Fecha:** 2026-11-07
**Ámbito:** todos los proyectos de Hermes (Rust, Java/Spring Boot, Tauri/TypeScript)
**Origen:** auditoría arquitectónica de SilverWarden-Rs (M1–M7)
**Estado:** obligatorio

**Cambios v1.1:** añadida §13 Convenciones de nombres (Rust, Java, TypeScript, React, Angular, Svelte).

---

## 0. Cómo usar esta guía

Esta guía no es un libro de estilo. Es un contrato de ingeniería.

Tres reglas de uso:

1. **Si una regla no tiene verificación, no es una regla.** Cada regla de este documento lleva asociado un comando, un test o un check de revisión.
2. **Las reglas obligatorias bloquean el merge.** Si el gate falla, no se integra. Sin excepciones informales.
3. **Las excepciones se documentan.** Toda desviación se registra en un ADR con motivo, alcance y fecha de revisión.

Niveles:

| Nivel | Significado | Consecuencia |
|---|---|---|
| **OBLIGATORIO** | Gate automático en CI | Bloquea merge |
| **RECOMENDADO** | Revisión humana | Requiere justificación si se omite |
| **CONTEXTO** | Aplica según el proyecto | Se documenta en el README del repo |

Los ejemplos de este documento salen de casos reales de SilverWarden-Rs. No son hipótesis.

---

## 1. Principios rectores

Diez reglas. Todo lo demás se deriva de ellas.

### P1. Contratos primero

Toda frontera entre componentes (CLI↔agente, UI↔backend, servicio↔servicio, módulo↔módulo) se define con tipos explícitos antes de implementar.

- Prohibido `String`, `serde_json::Value`, `Object` o `Map<String, Object>` como contrato entre capas.
- El contrato vive en un crate/módulo compartido y es la única fuente de verdad.
- Los consumidores no adivinan la forma de la respuesta.

**Verificación:** existe un test de contrato por cada variante del protocolo, con JSON dorado.

### P2. Una sola dirección de dependencias

El dominio no conoce el transporte. La UI no conoce la persistencia. El CLI no conoce la implementación del daemon.

```
adaptadores (CLI, GUI, HTTP, D-Bus)
        ↓
aplicación (casos de uso)
        ↓
dominio (tipos, reglas)
        ↓
infraestructura (solo implementa puertos)
```

**Verificación:** `cargo tree` sin ciclos; en Java, test de ArchUnit que prohíba las dependencias invertidas.

### P3. Sin estado global

Prohibido el singleton mutable, el `static mut`, el `lazy_static` con interior mutability y el "shared instance" como fallback.

- Todo se inyecta por constructor.
- Los tests construyen su propio mundo.
- El estado global es la causa raíz de la contaminación de datos entre tests y entre ejecuciones.

**Verificación:** `grep` de `static`, `lazy_static`, `OnceCell`, `shared_*` en revisión; cualquier aparición requiere justificación escrita.

### P4. Errores tipados

Un error es un dato, no un string.

- Rust: `thiserror` en librerías, `anyhow` solo en binarios.
- Java: excepciones de dominio + `ProblemDetail` en el borde HTTP.
- Cada error tiene un código estable que el cliente puede interpretar.

**Verificación:** prohibido `Result<T, String>` en APIs públicas. Gate de clippy + revisión.

### P5. Fronteras de confianza explícitas

Toda entrada externa se valida en el borde, una sola vez, y se convierte a un tipo de dominio válido.

- No hay dos rutas de entrada con reglas distintas.
- No hay rutas "de compatibilidad" que salten la autenticación.
- La validación es parte del contrato, no un `if` suelto.

**Verificación:** test de rechazo por cada frontera; revisión de que existe una sola ruta de autenticación.

### P6. Módulos pequeños y con una razón de cambio

Un archivo no debe tener más de una razón para cambiar.

| Métrica | Límite | Alarma |
|---|---:|---:|
| Líneas de producción por archivo | 800 | 500 |
| Líneas por función | 80 | 50 |
| Campos por struct de estado | 6 | 4 |
| Ramas por función | 15 | 10 |

**Verificación:** script de tamaño en CI. Falla el build si se supera el límite.

### P7. Tests de comportamiento, no de líneas

Se prueba lo que el sistema promete, no lo que el compilador ejecutó.

- Cobertura se mide sobre producción, nunca sobre el archivo completo.
- Cada bug corregido deja un test de regresión.
- Un test que solo existe para subir el porcentaje es deuda, no cobertura.

**Verificación:** script `coverage-production` que excluye `#[cfg(test)]`; gate ≥90%.

### P8. Aislamiento en tests

Un test no depende del entorno.

- Nunca escribe en `$HOME`, `~/.config` ni rutas del usuario.
- Nunca usa red real.
- Nunca depende del reloj real.
- Nunca depende del orden de ejecución.

**Verificación:** `TempDir` obligatorio; `Clock` inyectable; CI corre sin red saliente.

### P9. Seguridad y mínimo privilegio por defecto

La configuración segura es la que no requiere acción.

- Permisos `0600` por defecto.
- Cero secretos en logs, errores y telemetría.
- Cero capacidades implícitas en la UI.
- Cero `unwrap()` en rutas de producción que procesan entrada externa.

**Verificación:** `cargo audit` / OWASP Dependency-Check + checklist de seguridad por release.

### P10. Verificación sobre confianza

Ningún "está hecho" sin salida real.

- El agente que programa no declara el cierre.
- El cierre lo declara el comando, con su salida.
- "Debería funcionar" no es evidencia.

**Verificación:** el PR incluye la salida de los comandos, no un resumen.

---

## 2. Arquitectura

### 2.1. Límites de módulo

Un módulo se define por su razón de cambio, no por su tipo de archivo.

**Regla OBLIGATORIA:** un módulo no importa de otro módulo hermano; solo de capas inferiores.

Ejemplo correcto en Rust:

```
src/
  domain/        # tipos y reglas puras, sin IO
  application/   # casos de uso, orquestan dominio y puertos
  ports/         # traits que la aplicación necesita
  adapters/      # implementaciones concretas
  transport/     # IPC, HTTP, CLI
```

Ejemplo correcto en Java:

```
com.empresa.proyecto
  domain/          # entidades, value objects, reglas
  application/     # servicios de aplicación, puertos
  infrastructure/  # JPA, HTTP clients, mensajería
  api/             # controllers, DTOs
```

**Anti-ejemplo real:** `sw-agent` mezclaba dominio (handlers), transporte (socket), estado (`AgentState`), monitores y daemon en un archivo de 5.511 líneas.

### 2.2. Puertos y adaptadores

Toda dependencia externa (disco, red, reloj, notificaciones, biometría) se declara como puerto.

Rust:

```rust
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

pub trait VaultRepository: Send + Sync {
    async fn all(&self) -> Vec<Cipher>;
    async fn insert(&self, cipher: Cipher);
}
```

Java:

```java
public interface VaultRepository {
    List<Cipher> findAll();
    void save(Cipher cipher);
}
```

**Regla OBLIGATORIA:** el dominio no importa `std::fs`, `reqwest`, `Instant::now()`, `System.currentTimeMillis()`, `HttpClient` ni `JdbcTemplate`.

**Verificación:** ArchUnit en Java; revisión de imports en Rust.

### 2.3. Contratos en la frontera

Un contrato es un tipo versionado.

Rust:

```rust
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", content = "payload")]
pub enum Request {
    Status,
    Unlock { pin: Option<String> },
    ListLogins,
    // ...
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", content = "data")]
pub enum Response {
    Ok(Value),
    Error { code: ErrorCode, message: String },
}
```

Java:

```java
public sealed interface Request permits Status, Unlock, ListLogins {}
public record Unlock(String pin) implements Request {}
```

**Reglas:**

1. El contrato tiene tests de serialización con JSON dorado.
2. Los errores llevan código estable, no solo mensaje.
3. Los campos nuevos son opcionales o tienen valor por defecto.
4. El contrato no depende de tipos de persistencia.

**Verificación:** `tests/contract.rs` (Rust) o `ContractTest.java` (Java) por variante.

### 2.4. Estado y concurrencia

**Regla OBLIGATORIA:** un solo dueño del estado mutable.

- El estado se compone de structs pequeños, no de un god object.
- Un handler recibe solo la parte del estado que necesita.
- Los locks tienen orden documentado y no se anidan sin justificación.
- Nunca se hace IO mientras se sostiene un lock de escritura.

**Anti-ejemplo real:** `AgentState` con 12 campos pasaba `&mut` a los 19 handlers; cada uno podía mutar cualquier cosa.

**Verificación:** revisión de firmas; ningún handler recibe el estado completo.

### 2.5. Configuración

- La configuración se lee en un borde y se convierte a un tipo validado.
- No hay `env::var` disperso por el código.
- Los valores por defecto son seguros (TLS verificado, permisos restrictivos).
- La configuración inválida falla al arrancar, no en la primera petición.

**Verificación:** un único `Config::load()`; test de configuración inválida.

### 2.6. Observabilidad

- Logs estructurados, con niveles.
- Nunca se registran secretos, tokens, PINs ni claves.
- Cada operación crítica tiene un identificador de correlación.
- Los errores incluyen contexto, no solo "failed".

**Verificación:** grep de campos sensibles en logs; revisión manual por release.

---

## 3. Rust

### 3.1. Layout del workspace

```
crates/
  <dominio>/        # sin IO, sin async si se puede evitar
  <aplicacion>/     # casos de uso
  <adaptadores>/    # implementaciones de puertos
  <bin>/            # entrypoints finos
```

**Reglas:**

- Un crate = un propósito.
- Los binarios no contienen lógica; solo cablean dependencias.
- `lib.rs` no debe superar 300 líneas; re-exporta y poco más.

### 3.2. Errores

```rust
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("vault locked")]
    Locked,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("server error: {0}")]
    Server(String),
}
```

- `thiserror` en librerías.
- `anyhow` solo en `main`.
- Prohibido `Result<T, String>` en APIs públicas.
- Prohibido `unwrap()`/`expect()` en rutas que procesan entrada externa.
- Los errores de dominio no contienen detalles de infraestructura.

**Verificación:** clippy + grep de `unwrap()` en producción.

### 3.3. Async

- Nunca bloquear el runtime: `std::fs`, `std::thread::sleep`, clientes síncronos → `spawn_blocking`.
- Toda operación de red tiene timeout.
- La cancelación se propaga; no se ignoran `JoinHandle`.
- No se sostienen locks a través de `.await` sin justificación.

**Verificación:** clippy `await_holding_lock`; revisión de timeouts.

### 3.4. Higiene de memoria y secretos

- `zeroize` en todo buffer que contenga claves.
- `mlock`/`madvise` cuando el secreto vive más de una operación.
- `Debug` manual y redactado para tipos sensibles.
- Nunca `Clone` en tipos con secretos sin justificación.

**Verificación:** test de `Debug` redactado; revisión de `derive(Debug)` en tipos sensibles.

### 3.5. Diseño de API

- Newtypes para identificadores (`UserId`, no `String`).
- Prohibidos los parámetros `bool` en APIs públicas; usar enums.
- Builders para structs con más de 4 campos.
- `#[non_exhaustive]` en enums públicos que puedan crecer.

### 3.6. Testing

| Nivel | Dónde | Qué prueba |
|---|---|---|
| Unitario | `#[cfg(test)]` en el módulo | Lógica pura, casos borde |
| Integración | `tests/` | Contratos, sockets, HTTP con mock |
| Propiedad | `proptest` | Serialización, cifrado, parsers |
| Fuzz | `fuzz/` | Entradas no confiables |

**Reglas:**

- `TempDir` para todo path.
- `Clock` inyectable para todo tiempo.
- `wiremock`/`MockWebServer` para red.
- Un bug = un test de regresión con el número de issue en el nombre.

### 3.7. Dependencias

- Justificar cada dependencia nueva en el PR.
- Preferir crates mantenidos y con auditoría.
- `cargo audit` en CI.
- Revisar `cargo tree -d` para duplicados.

---

## 4. Java / Spring Boot

### 4.1. Layout Gradle

```
settings.gradle.kts
build.gradle.kts
  :domain
  :application
  :infrastructure
  :api
```

- `domain` sin Spring.
- `application` con interfaces de puertos.
- `infrastructure` implementa.
- `api` expone HTTP.

**Verificación:** ArchUnit impide que `domain` importe `org.springframework`.

### 4.2. Capas

```
Controller → Service (application) → Repository (port) → Adapter (JPA/HTTP)
```

- El controller no contiene lógica de negocio.
- El service no conoce HTTP.
- El repository no devuelve entidades JPA al exterior.

### 4.3. DTO vs entidad

- Nunca se serializa una entidad JPA.
- Los DTO son `record` inmutables.
- La conversión es explícita y testeada.

### 4.4. Errores

```java
@RestControllerAdvice
public class GlobalExceptionHandler {
    @ExceptionHandler(DomainException.class)
    ProblemDetail handle(DomainException ex) {
        return ProblemDetail.forStatusAndDetail(ex.status(), ex.getMessage());
    }
}
```

- `ProblemDetail` (RFC 7807) para HTTP.
- Excepciones de dominio tipadas.
- Nunca `e.printStackTrace()`.
- Nunca devolver el stack trace al cliente.

### 4.5. Validación

- `jakarta.validation` en el borde.
- Validación de dominio en el dominio (no solo anotaciones).
- Rechazo con 400 y detalle de campo.

### 4.6. Transacciones

- `@Transactional` en la capa de aplicación, no en controllers.
- Sin llamadas de red dentro de una transacción.
- Idempotencia en operaciones que se reintentan.

### 4.7. Configuración y secretos

- `application.yml` sin secretos.
- Secretos por variables de entorno o gestor.
- Perfiles explícitos (`dev`, `test`, `prod`).
- `prod` sin `ddl-auto: update`.

### 4.8. Testing

- JUnit 5 + AssertJ.
- Testcontainers para base de datos y servicios externos.
- ArchUnit para dependencias.
- `@WebMvcTest` para controllers, `@SpringBootTest` solo cuando haga falta.

### 4.9. Herramientas

| Herramienta | Uso | Gate |
|---|---|---|
| Spotless | Formato | `spotlessCheck` |
| ErrorProne | Bugs estáticos | build |
| Checkstyle | Estilo | build |
| JaCoCo | Cobertura | ≥90% |
| OWASP Dependency-Check | CVEs | build |
| ArchUnit | Dependencias | test |

---

## 5. Frontend (Tauri + Svelte/TypeScript)

### 5.1. Arquitectura

```
Vistas (Svelte)
   ↓
Estado (store / máquina de estados)
   ↓
Gateway (src/lib/api/agent.ts)
   ↓
invoke() de Tauri
   ↓
Backend Rust (sw-client)
```

**Regla OBLIGATORIA:** las vistas no llaman `invoke` directamente. Solo el gateway.

### 5.2. IPC tipado

- Los tipos se generan desde Rust (`ts-rs`, `specta`) o se mantienen en un único archivo compartido.
- Prohibido `any`.
- Prohibido adivinar la forma de la respuesta con fallbacks (`payload.logins ?? payload.data ?? payload`).

**Anti-ejemplo real:** el comando `list_logins` de la GUI probaba cuatro formas distintas de respuesta porque no había contrato.

### 5.3. Máquina de estados

Los estados de la UI son excluyentes:

```
disconnected → locked → unlocking → unlocked → syncing
                      ↘ error ↗
```

Prohibido modelar el estado con booleanos independientes (`isLoading`, `isSyncing`, `isLocking`, `error`). Eso permite estados imposibles.

**Verificación:** un test por transición; el tipo de estado es una unión discriminada.

### 5.4. Seguridad en Tauri

- CSP estricta.
- `capabilities` mínimas: solo los comandos que la vista usa.
- Sin `shell` ni `fs` amplios.
- Sin cargar contenido remoto en la ventana principal.
- Validación de entrada también en Rust (no confiar en el frontend).

### 5.5. Accesibilidad

- Contraste mínimo 4.5:1.
- Foco visible en todo elemento interactivo.
- `aria-label` en botones con solo icono.
- Navegación completa por teclado.
- Texto mínimo `0.875rem`.

### 5.6. Estados de interfaz

Toda vista define cinco estados:

1. Carga (skeleton, no spinner genérico).
2. Vacío (mensaje + acción).
3. Error (mensaje + reintento).
4. Éxito.
5. Sin conexión.

**Regla:** no se considera terminada una vista que solo implementa el camino feliz.

### 5.7. Design tokens

- Cero colores, tamaños o márgenes hardcodeados.
- Todo por variables CSS.
- Los temas se validan en claro y oscuro.

### 5.8. Testing de frontend

- `svelte-check` sin errores.
- `vite build` sin warnings.
- Vitest para lógica de estado.
- Un smoke E2E de arranque.

---

## 6. Seguridad

### 6.1. Modelo de amenazas por feature

Toda feature que cruce una frontera de confianza incluye un mini modelo STRIDE en su ADR:

| Amenaza | Pregunta |
|---|---|
| Spoofing | ¿Quién puede hacerse pasar por otro? |
| Tampering | ¿Qué dato puede modificarse en tránsito o en reposo? |
| Repudiation | ¿Hay auditoría de la acción? |
| Information disclosure | ¿Qué se filtra en logs, errores o tiempos? |
| Denial of service | ¿Qué recurso se puede agotar? |
| Elevation of privilege | ¿Qué ruta permite saltarse la autorización? |

### 6.2. Fronteras de confianza

Documenta explícitamente:

- Socket Unix (local, confiable con `SO_PEERCRED`).
- HTTP local (requiere token).
- HTTP remoto (TLS + auth).
- UI (no confiable; validar en backend).
- Extensiones (sandbox; sin acceso a secretos).

**Regla OBLIGATORIA:** una sola ruta de autenticación por frontera. Prohibidas las rutas alternativas "por compatibilidad".

### 6.3. Secretos

- Nunca en logs, errores, telemetría ni nombres de archivo.
- `zeroize` al salir de scope.
- Permisos `0600` en archivos que los contienen.
- Rotación documentada.
- Nunca en el frontend.

### 6.4. Criptografía

- Nunca criptografía propia.
- Librerías auditadas y mantenidas.
- Comparaciones en tiempo constante para MACs y tokens.
- IV/nonce únicos por operación.
- KDF con parámetros documentados y versionados.

### 6.5. Cadena de suministro

- `cargo audit` / OWASP Dependency-Check en CI.
- Lockfile commiteado.
- Dependencias nuevas justificadas.
- Revisión de advisories con excepción documentada y fecha.

### 6.6. Logs y privacidad

- Sin PII innecesaria.
- Sin cuerpos completos de peticiones.
- Niveles correctos: `error` para fallos accionables, `warn` para degradación, `info` para eventos de negocio.

---

## 7. Testing

### 7.1. Pirámide

```
        E2E (pocos, críticos)
      Integración (contratos, adaptadores)
    Unitarios (lógica, casos borde)
```

### 7.2. Qué se prueba en cada nivel

| Nivel | Se prueba | No se prueba |
|---|---|---|
| Unitario | Reglas, validaciones, parsers | IO real |
| Integración | Contrato, socket, HTTP, BD | UI |
| E2E | Flujo completo de usuario | Detalles internos |

### 7.3. Tests de contrato

Obligatorios en toda frontera:

- Serialización/deserialización de cada variante.
- Compatibilidad hacia atrás (campo nuevo opcional).
- Error con código estable.

### 7.4. Caracterización antes de refactor

Antes de tocar un módulo grande:

1. Capturar la salida actual de cada operación.
2. Guardarla como snapshot.
3. Refactorizar.
4. Verificar que los snapshots no cambian.

**Regla:** sin snapshots, no hay refactor de más de 200 líneas.

### 7.5. Determinismo

| Fuente de no determinismo | Solución |
|---|---|
| Tiempo | `Clock` inyectable / `FakeClock` |
| Aleatoriedad | Semilla fija |
| Red | Mock server |
| Filesystem | `TempDir` |
| Orden | Tests independientes |
| Concurrencia | `pause()`/`advance()` o barreras |

### 7.6. Cobertura

- Se mide sobre producción.
- Se excluye `#[cfg(test)]`.
- Gate: ≥90% por crate de núcleo, ≥95% en seguridad/cripto.
- La cobertura es un piso, no un objetivo.

### 7.7. Fuzzing

Obligatorio en:

- Parsers de formatos externos.
- Criptografía (descifrado).
- Serialización de protocolos.

### 7.8. Regresión

Todo bug corregido incluye:

- Test que falla antes del fix.
- Test que pasa después.
- Referencia al issue en el nombre del test.

---

## 8. Proceso y CI

### 8.1. Gates

**Rust**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo llvm-cov --workspace --summary-only     # ≥90% producción
cargo audit
./scripts/check-file-size.sh                  # ≤800 líneas
./scripts/coverage-production.py              # excluye #[cfg(test)]
```

**Java**

```bash
./gradlew spotlessCheck
./gradlew check                               # JUnit 5 + ErrorProne + ArchUnit
./gradlew jacocoTestCoverageVerification      # ≥90%
./gradlew dependencyCheckAnalyze
```

**Tauri**

```bash
pnpm svelte-check
pnpm vite build
cargo check --manifest-path src-tauri/Cargo.toml
```

### 8.2. Commits

Formato: `tipo(ámbito): descripción`

Tipos: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `perf`, `security`.

- Un commit = un cambio lógico.
- El mensaje explica el porqué, no el qué.
- `!` para breaking change.

### 8.3. Pull requests

Todo PR incluye:

1. Contexto y problema.
2. Qué cambia y qué no.
3. Cómo se verificó (salida real de comandos).
4. Riesgos y rollback.
5. Checklist de la sección 9.

### 8.4. ADRs

Toda decisión que cumpla al menos uno de estos criterios:

- Afecta a más de un módulo.
- Introduce una dependencia.
- Cambia un contrato.
- Tiene alternativas razonables.
- Es difícil de revertir.

Formato: contexto, decisión, alternativas, consecuencias, fecha de revisión.

### 8.5. Definition of Done

Una tarea está hecha cuando:

- [ ] Cumple el criterio de aceptación.
- [ ] Tiene tests unitarios y de casos borde.
- [ ] Tiene test de contrato si cruza una frontera.
- [ ] Clippy/Spotless sin warnings.
- [ ] Cobertura de producción no baja.
- [ ] Documentación actualizada (ADR si aplica).
- [ ] Sin `TODO` sin issue.
- [ ] Verificado con salida real.

### 8.6. Trabajo con IA

Reglas no negociables:

1. **La IA no declara el cierre.** Lo declara el comando.
2. **La IA lee antes de escribir.** `cat`/`grep` del código real.
3. **La IA no inventa APIs.** Si no lo ha visto, lo busca.
4. **Verificar el diff, no el resumen.** `git diff`, no `--stat`.
5. **Un cambio a la vez.** No mezclar refactor y feature.
6. **Si la IA dice "debería funcionar", no está hecho.**
7. **Los tests que escribe la IA se revisan como código de producción.**
8. **Nunca pegar secretos en el prompt.**

### 8.7. Revisión de código

Checklist mínimo:

- [ ] ¿Hay una sola ruta de entrada?
- [ ] ¿Los errores son tipados?
- [ ] ¿Hay estado global nuevo?
- [ ] ¿El archivo supera 800 líneas?
- [ ] ¿Hay `unwrap()` en producción?
- [ ] ¿Los tests escriben en `$HOME`?
- [ ] ¿Se añadió una dependencia sin justificar?
- [ ] ¿El contrato cambió sin test?
- [ ] ¿Se registran secretos en logs?

---

## 9. Checklists operativas

### 9.1. Antes de commit

- [ ] `cargo fmt` / `spotlessApply`
- [ ] `cargo clippy -D warnings` / `gradlew check`
- [ ] Tests del módulo tocado
- [ ] `git diff` revisado línea a línea
- [ ] Sin archivos temporales ni secretos
- [ ] Mensaje con tipo y ámbito

### 9.2. Antes de PR

- [ ] Suite completa verde
- [ ] Cobertura de producción no baja
- [ ] Test de contrato si cambió una frontera
- [ ] ADR si es decisión arquitectónica
- [ ] Sin `TODO` sin issue
- [ ] Salida real de comandos en la descripción

### 9.3. Antes de refactor

- [ ] Snapshots de caracterización
- [ ] Cobertura actual medida
- [ ] Alcance acotado (un módulo)
- [ ] Plan de commits pequeños
- [ ] Rollback identificado

### 9.4. Antes de release

- [ ] `cargo audit` / OWASP sin CVEs nuevas
- [ ] Smoke test local
- [ ] Smoke test contra servicio real
- [ ] Migración de datos probada
- [ ] Documentación actualizada
- [ ] Versión y changelog
- [ ] Backup y rollback documentados

### 9.5. Antes de auditar

- [ ] Mapa de fronteras de confianza
- [ ] Inventario de rutas de entrada
- [ ] Inventario de dependencias
- [ ] Inventario de secretos y su ciclo de vida
- [ ] Métricas de tamaño y cobertura
- [ ] Deuda técnica priorizada

---

## 10. Catálogo de anti-patrones

Cada entrada incluye el caso real que la originó.

| # | Anti-patrón | Caso en SilverWarden | Prevención | Detección |
|---:|---|---|---|---|
| 1 | Ruta de autenticación alternativa | `handle_request` desbloqueaba con `is_locked = false` sin verificar PIN | P5, P1 | Revisión: una sola ruta de auth |
| 2 | Protocolo duplicado | `IpcMessage` vs `IpcRequest`/`IpcResponse` | P1, P2 | grep de tipos de request |
| 3 | God object | `AgentState` con 12 campos | P6, P3 | script de campos |
| 4 | God function | `handle_command` 858 líneas | P6 | script de tamaño |
| 5 | Singleton oculto | `shared_vault_agent()` como fallback | P3 | grep de `shared_*` |
| 6 | Lógica duplicada entre clientes | Sync en CLI y en agente | P1, P2 | revisión de flujos |
| 7 | Error como string | 19 handlers `Result<_, String>` | P4 | clippy + grep |
| 8 | Cliente que adivina el contrato | GUI con 4 fallbacks de respuesta | P1 | grep de `??`/fallbacks |
| 9 | Cobertura inflada | Tests inline en `main.rs` | P7 | script de producción |
| 10 | Test no determinista | `tokio::time::sleep` en PinCache | P8 | grep de `sleep` |
| 11 | Frontend fuera de CI | `sw-gui` excluido del workspace | P10 | CI matrix |
| 12 | Estado de UI imposible | 6 booleanos independientes | P6 | FSM + test de transiciones |
| 13 | Dependencia invertida | Dominio importando transporte | P2 | ArchUnit / revisión |
| 14 | Secreto en log | Debug derivado en tipo sensible | P9 | test de `Debug` |
| 15 | Configuración insegura por defecto | TLS verificado solo si se activa | P9 | test de defaults |
| 16 | Migración sin rollback | Cambio de formato de vault | P10 | checklist de release |
| 17 | `unwrap()` en entrada externa | Parseo de payload | P4 | clippy + grep |
| 18 | Lock a través de `await` | Estado global bloqueado en IO | P6 | clippy `await_holding_lock` |
| 19 | Documento de arquitectura sin decisiones | `arquitectura-v2.md` de 1,4 KB | P10 | ADR obligatorio |
| 20 | Métrica hardcodeada | Rangos de línea fijos en docs | P7 | script automático |

---

## 11. Plantillas

### 11.1. ADR

```markdown
# ADR-NNN — Título

**Fecha:** YYYY-MM-DD
**Estado:** propuesto | aceptado | rechazado | reemplazado por ADR-NNN

## Contexto
Qué problema hay. Qué restricciones existen.

## Decisión
Qué se decide, en una frase.

## Alternativas consideradas
| Alternativa | Pros | Contras | Motivo de descarte |

## Consecuencias
Positivas, negativas, deuda asumida.

## Verificación
Cómo se comprueba que la decisión se cumple.

## Revisión
Fecha en la que se revisa.
```

### 11.2. PR

```markdown
## Contexto
## Qué cambia
## Qué no cambia
## Cómo se verificó
(pegar salida real de comandos)
## Riesgos
## Rollback
## Checklist
- [ ] tests
- [ ] clippy/spotless
- [ ] cobertura
- [ ] contrato
- [ ] ADR
```

### 11.3. Historia de usuario

```markdown
**Historia:** Como <rol>, quiero <acción> para <beneficio>.

**Criterios de aceptación:**
- [ ] ...
- [ ] Casos borde: ...

**Contrato afectado:** sí/no
**Migración de datos:** sí/no
**Modelo de amenazas:** sí/no
**Tests requeridos:** unitarios / contrato / integración / E2E
```

### 11.4. Mini threat model

```markdown
| Amenaza | Vector | Mitigación | Test |
|---|---|---|---|
| Spoofing | | | |
| Tampering | | | |
| Repudiation | | | |
| Information disclosure | | | |
| DoS | | | |
| Elevation of privilege | | | |
```

---

## 12. Adopción en un proyecto existente

No se reescribe todo el día uno. Se aplica el principio de **ratchet**: el listón solo sube.

### Fase A — Medir (1 semana)

1. Script de tamaño de archivos.
2. Script de cobertura de producción.
3. Inventario de fronteras y rutas de entrada.
4. Inventario de deuda con impacto.

### Fase B — Bloquear lo nuevo (1 semana)

1. Activar gates en CI.
2. Añadir `#![deny(warnings)]` o equivalente.
3. Congelar el tamaño: ningún archivo puede crecer.
4. Prohibir nuevas dependencias sin ADR.

### Fase C — Reducir (continuo)

1. Un módulo por sprint.
2. Un anti-patrón por sprint.
3. Cada refactor con snapshots.
4. Cada cierre con evidencia.

### Métricas de seguimiento

| Métrica | Objetivo |
|---|---|
| Archivos >800 líneas | 0 |
| Handlers con `Result<_, String>` | 0 |
| Rutas de autenticación | 1 por frontera |
| Cobertura de producción | ≥90% |
| Tests que tocan `$HOME` | 0 |
| ADRs por decisión arquitectónica | 1 |

---

## 13. Convenciones de nombres

Basado en las guías oficiales de Rust (RFC 430 + Rust API Guidelines), Java (Google Java Style + Oracle), TypeScript (Google TypeScript Style), React, Angular y Svelte/SvelteKit.

### 13.1. Reglas de oro

1. **Un concepto, un nombre.** El mismo dato se llama igual en todas las capas, salvo la transformación de caso que exija el lenguaje.
2. **El nombre dice qué es, no cómo se implementa.** `VaultStore`, no `VaultManagerImpl`.
3. **Sin abreviaturas ambiguas.** `count`, no `cnt`; `request`, no `req` (salvo scope de 3 líneas).
4. **Sin negaciones.** `is_ready`, no `is_not_ready`.
5. **Unidades en el nombre.** `timeout_ms`, `size_bytes`, `amount_cents`.
6. **Plural para colecciones, singular para elementos.** `logins: Vec<Login>`, `login: Login`.
7. **Booleanos con prefijo.** `is_`, `has_`, `can_`, `should_`, `needs_`.
8. **Longitud proporcional al alcance.** `i` en un bucle de 3 líneas; `index` en una función de 50.
9. **Consistencia por encima de preferencia.** Si el repo ya usa una forma, no la cambies a medias.
10. **Sin sufijos comodín.** `Helper`, `Util`, `Manager`, `Data`, `Info` no son nombres; son señales de que falta pensar el diseño.

### 13.2. Rust

Referencia: [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/naming.html) (C-CASE, C-CONV, C-GETTER, C-ITER, C-FEATURE).

| Elemento | Convención | Ejemplo |
|---|---|---|
| Crate (package) | `snake_case` | `sw-bitwarden-api` (package) / `sw_bitwarden_api` (lib) |
| Módulo | `snake_case`, sustantivo singular | `vault`, `sync`, `pin_cache` |
| Archivo | `snake_case.rs` | `pin_cache.rs` |
| Struct / Enum / Trait / Type alias | `UpperCamelCase` | `VaultStore`, `CipherType`, `Clock` |
| Variante de enum | `UpperCamelCase` | `CipherType::SshKey` |
| Función / método | `snake_case` | `load_sync_data`, `is_locked` |
| Variable / parámetro | `snake_case` | `config_key`, `socket_path` |
| Constante / static | `SCREAMING_SNAKE_CASE` | `MAX_IPC_MESSAGE_SIZE` |
| Parámetro de tipo | `UpperCamelCase`, corto | `T`, `K`, `V`, `E` |
| Lifetime | minúscula corta | `'a`, `'de` |
| Macro | `snake_case!` | `json!`, `assert_eq!` |
| Feature de Cargo | `kebab-case` | `rustls-tls`, `test-util` |
| Binario | `kebab-case` | `silverwarden` |

**Acrónimos:** se tratan como una sola palabra.

```rust
// Bien
HttpClient, JsonParser, Uuid, ApiUrl, TlsConfig
// Mal
HTTPClient, JSONParser, UUID, APIURL, TLSConfig
```

**Getters:** sin prefijo `get_`.

```rust
// Bien
fn len(&self) -> usize
fn is_empty(&self) -> bool
fn vault(&self) -> &Arc<VaultStore>
// Mal
fn get_len(&self) -> usize
fn get_vault(&self) -> &Arc<VaultStore>
```

**Conversiones (C-CONV):**

| Prefijo | Coste | Ejemplo |
|---|---|---|
| `as_` | barato, por referencia | `as_str`, `as_bytes` |
| `to_` | caro, crea copia | `to_string`, `to_vec` |
| `into_` | consume y devuelve otro tipo | `into_inner`, `into_iter` |

**Iteradores (C-ITER):** `iter()`, `iter_mut()`, `into_iter()`.

**Booleanos:** `is_locked`, `has_pin`, `can_unlock`, `should_sync`, `needs_reload`.

**Errores:** `AgentError`, `CryptoError`, `ConfigError`; variantes descriptivas, no `Failed` a secas.

**Tests:** `snake_case` descriptivo. El prefijo `test_` es opcional; si el repo lo usa, se mantiene por consistencia.

```rust
// Bien
fn sync_returns_error_when_vault_is_locked()
fn unlock_uses_pin_cache_when_valid()
// Mal
fn test1()
fn test_sync()
```

**Nombres a evitar en Rust:** `Manager`, `Helper`, `Util`, `Handler` como tipo principal. Prefiere el dominio: `SyncService`, `PinCache`, `VaultRepository`.

### 13.3. Java / Spring Boot

Referencia: [Google Java Style Guide](https://google.github.io/styleguide/javaguide.html) y Oracle Code Conventions.

| Elemento | Convención | Ejemplo |
|---|---|---|
| Package | minúsculas, dominio inverso, sin guiones | `com.empresa.proyecto.vault` |
| Clase / Interfaz / Enum / Record | `UpperCamelCase` | `VaultService`, `CipherType` |
| Método | `lowerCamelCase` | `findAll`, `isLocked` |
| Variable / parámetro | `lowerCamelCase` | `configKey`, `socketPath` |
| Constante | `UPPER_SNAKE_CASE` | `MAX_MESSAGE_SIZE` |
| Parámetro de tipo | `T`, `E`, `K`, `V` o `UpperCamelCase` | `T`, `ResponseT` |
| Archivo | mismo nombre que la clase pública | `VaultService.java` |
| Test | `<Clase>Test` | `VaultServiceTest.java` |

**Acrónimos:** igual que Rust, una sola palabra.

```java
// Bien
HttpClient, JsonParser, Uuid, ApiUrl, UserId
// Mal
HTTPClient, JSONParser, UUID, APIURL, UserID
```

**Interfaces:** sin prefijo `I`.

```java
// Bien
interface VaultRepository
// Mal
interface IVaultRepository
```

**Implementaciones:** prefijo que describa la tecnología, no `Impl`.

```java
// Bien
class JpaVaultRepository implements VaultRepository
class BitwardenSyncService implements SyncService
// Mal
class VaultRepositoryImpl
```

**DTOs:** sufijo por rol.

```java
record UnlockRequest(String pin) {}
record UnlockResponse(boolean unlocked) {}
record LoginDto(String name, String username) {}
```

**Excepciones:** sufijo `Exception`.

```java
class VaultLockedException extends DomainException
class CipherNotFoundException extends DomainException
```

**Booleanos:** `isActive`, `hasPermission`, `canUnlock`, `shouldSync`.

**Métodos de test:** patrón `metodo_estado_resultado` o `should_..._when_...`.

```java
@Test
void unlock_withWrongPin_returnsUnauthorized() {}

@Test
void shouldReturnUnauthorizedWhenPinIsWrong() {}
```

**Nombres a evitar:** `Manager`, `Helper`, `Util`, `Processor`, `Handler` como clase principal. Si necesitas `UserManager`, probablemente sean dos servicios.

### 13.4. TypeScript

Referencia: [Google TypeScript Style Guide](https://google.github.io/styleguide/tsguide.html).

| Elemento | Convención | Ejemplo |
|---|---|---|
| Variable / parámetro | `camelCase` | `socketPath`, `isLoading` |
| Función / método | `camelCase` | `loadLogins`, `formatDate` |
| Clase / Interfaz / Type / Enum | `PascalCase` | `AgentClient`, `LoginItem` |
| Miembro de enum | `PascalCase` o `UPPER_SNAKE_CASE` | `Login`, `SshKey` |
| Constante de módulo | `UPPER_SNAKE_CASE` | `MAX_RETRIES` |
| Constante local | `camelCase` | `const timeout = 5000` |
| Parámetro de tipo | `T`, `K`, `V` | `Map<K, V>` |
| Archivo (módulo) | `kebab-case` | `agent-client.ts` |
| Archivo (componente) | `PascalCase` | `UserCard.svelte` |
| Archivo (hook) | `use-` + `kebab-case` | `use-auth.ts` |
| Archivo (test) | `.test.ts` / `.spec.ts` | `agent-client.test.ts` |

**Interfaces:** sin prefijo `I`.

```ts
// Bien
interface LoginItem { ... }
type LoginId = string
// Mal
interface ILoginItem { ... }
```

**Booleanos:** `is`, `has`, `can`, `should`.

```ts
const isLoading = true;
const hasPermission = false;
const canRetry = true;
```

**Genéricos:** `T`, `K`, `V`; si hay más de dos, nombres descriptivos (`TResponse`, `TRequest`).

**Nombres a evitar:** `data`, `info`, `item`, `obj`, `temp`, `res`, `req` fuera de scopes de 3 líneas. En su lugar, el dominio: `login`, `vaultStatus`, `syncResult`.

### 13.5. React

| Elemento | Convención | Ejemplo |
|---|---|---|
| Componente | `PascalCase` | `UserCard`, `LoginForm` |
| Archivo de componente | `PascalCase.tsx` | `UserCard.tsx` |
| Hook | `use` + `PascalCase` | `useAuth`, `useVault` |
| Archivo de hook | `use-` + `kebab-case.ts` | `use-auth.ts` |
| Props | `<Componente>Props` | `UserCardProps` |
| Contexto | `<Nombre>Context` | `AuthContext` |
| Provider | `<Nombre>Provider` | `AuthProvider` |
| Handler interno | `handle` + `Evento` | `handleSubmit`, `handleCopy` |
| Prop de evento | `on` + `Evento` | `onSubmit`, `onCopy` |
| Setter de estado | `set` + `Valor` | `const [user, setUser] = useState()` |
| Booleano | `is` / `has` / `can` | `isOpen`, `hasError` |
| Constante de módulo | `UPPER_SNAKE_CASE` | `MAX_ITEMS` |

**Reglas:**

- Un archivo, un componente principal.
- El nombre del archivo coincide con el del componente.
- Los hooks empiezan por `use` (regla del linter).
- Los componentes no se nombran por su estilo (`BlueButton`) sino por su función (`PrimaryButton`).

### 13.6. Angular

Referencia: [Angular Style Guide](https://angular.dev/style-guide).

| Elemento | Convención | Ejemplo |
|---|---|---|
| Archivo | `kebab-case` + `.tipo.ts` | `user-profile.component.ts` |
| Clase | `PascalCase` + sufijo de tipo | `UserProfileComponent` |
| Servicio | `PascalCase` + `Service` | `AuthService` |
| Guard | `PascalCase` + `Guard` | `AuthGuard` |
| Interceptor | `PascalCase` + `Interceptor` | `AuthInterceptor` |
| Pipe | `PascalCase` + `Pipe` | `CurrencyFormatPipe` |
| Directiva | `PascalCase` + `Directive` | `HighlightDirective` |
| Selector | `kebab-case` con prefijo de app | `app-user-profile` |
| Directiva (atributo) | `camelCase` con prefijo | `appHighlight` |
| Pipe (nombre) | `camelCase` con prefijo | `appCurrency` |
| Test | `.spec.ts` | `user-profile.component.spec.ts` |
| Carpeta | `kebab-case` | `user-profile/` |
| Observable | sufijo `$` | `users$`, `currentUser$` |
| Signal | sin sufijo | `users`, `currentUser` |
| Miembro privado | `camelCase`, sin `_` | `private vaultService` |

**Reglas:**

- El sufijo de tipo es obligatorio (`Component`, `Service`, `Guard`, `Pipe`, `Directive`).
- Los selectores llevan prefijo de aplicación para evitar colisiones.
- Los observables terminan en `$`; los signals no.
- No se usa `_` como prefijo de privados (el `#` o `private` ya lo expresan).

### 13.7. Svelte / SvelteKit

Referencia: [Svelte docs](https://svelte.dev/docs) y [SvelteKit routing](https://svelte.dev/docs/kit/routing).

| Elemento | Convención | Ejemplo |
|---|---|---|
| Componente | `PascalCase.svelte` | `UserCard.svelte` |
| Ruta | carpeta `kebab-case` | `src/routes/reset-password/` |
| Archivo de ruta | nombre reservado | `+page.svelte`, `+layout.svelte` |
| Endpoint | nombre reservado | `+server.ts`, `+page.server.ts` |
| Prop | `camelCase` | `userName`, `isOpen` |
| Runa | `$state`, `$derived`, `$effect` | `let count = $state(0)` |
| Store (Svelte 4) | `camelCase` + `Store` opcional | `vaultStore`, `auth` |
| Suscripción a store | prefijo `$` | `$vaultStore` |
| Handler | `on` + `Evento` (Svelte 5) | `onclick`, `onsubmit` |
| Clase CSS | `kebab-case` o BEM | `login-form__input` |
| Variable CSS | `--kebab-case` | `--color-primary` |

**Reglas:**

- Los componentes van en `PascalCase`; las rutas en `kebab-case`.
- Las props son `camelCase` y tipadas.
- En Svelte 5, los eventos se escriben sin `:` (`onclick`), no `on:click`.
- Los stores exportados se nombran por su dominio (`vault`, `session`), no `store1`.
- Las variables CSS siguen el sistema de design tokens (`--space-4`, `--color-bg`).

### 13.8. Nombres entre capas

El mismo concepto cambia de caso según el lenguaje. La regla es: **un concepto, un nombre base**.

| Concepto | Rust | TypeScript | Java | JSON (API) | Base de datos |
|---|---|---|---|---|---|
| Clave simétrica de usuario | `user_symmetric_key` | `userSymmetricKey` | `userSymmetricKey` | `userSymmetricKey` | `user_symmetric_key` |
| Fecha de creación | `created_at` | `createdAt` | `createdAt` | `createdAt` | `created_at` |
| Identificador de cipher | `cipher_id` | `cipherId` | `cipherId` | `cipherId` | `cipher_id` |
| Estado bloqueado | `is_locked` | `isLocked` | `isLocked` | `isLocked` | `is_locked` |

**Regla OBLIGATORIA:** el formato del cable se decide una vez por contrato y se documenta.

- API nueva Rust-first → `snake_case` en JSON.
- API nueva TS-first → `camelCase` en JSON.
- Compatibilidad con Bitwarden/Vaultwarden → respetar su formato (`camelCase`).
- En Rust se mapea con `#[serde(rename_all = "camelCase")]`; nunca se deja al azar.

### 13.9. Infraestructura

**Base de datos**

| Elemento | Convención | Ejemplo |
|---|---|---|
| Tabla | plural `snake_case` | `users`, `vault_items` |
| Columna | `snake_case` | `created_at`, `user_id` |
| Clave primaria | `id` | `id` |
| Clave foránea | `<entidad>_id` | `user_id` |
| Índice | `idx_<tabla>_<columnas>` | `idx_vault_items_user_id` |
| Único | `uq_<tabla>_<columnas>` | `uq_users_email` |
| Check | `ck_<tabla>_<regla>` | `ck_users_email_format` |
| Foreign key | `fk_<tabla>_<tabla_ref>` | `fk_vault_items_users` |

**CLI**

| Elemento | Convención | Ejemplo |
|---|---|---|
| Comando | `kebab-case` | `config setup`, `ssh list` |
| Flag largo | `--kebab-case` | `--config-path`, `--no-ssh` |
| Flag corto | una letra | `-c`, `-p` |
| Variable de entorno | `UPPER_SNAKE_CASE` con prefijo | `SILVERWARDEN_CONFIG_PATH` |

**Git**

| Elemento | Convención | Ejemplo |
|---|---|---|
| Rama | `tipo/issue-descripcion` | `feat/123-typed-ipc` |
| Commit | Conventional Commits | `feat(ipc): add typed Request enum` |
| Tipos | `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `perf`, `security` | — |

**Archivos y documentación**

| Elemento | Convención | Ejemplo |
|---|---|---|
| Documento de continuidad | `NN-tema.md` | `04-buenas-practicas.md` |
| ADR | `adr-NNNN-titulo.md` | `adr-0053-local-rest-api.md` |
| Fixture | `kebab-case.json` | `sync-vaultwarden.json` |
| Script | `kebab-case.sh` | `check-file-size.sh` |

**Tests**

| Lenguaje | Patrón | Ejemplo |
|---|---|---|
| Rust | `snake_case` descriptivo | `sync_returns_error_when_locked` |
| Java | `metodo_estado_resultado` | `unlock_withWrongPin_returnsUnauthorized` |
| TypeScript | `describe` + `it` en frase | `describe('AgentClient')` / `it('returns error when socket is missing')` |

### 13.10. Tabla de decisión rápida

| Si el nombre es… | Entonces… |
|---|---|
| Un booleano | `is_`, `has_`, `can_`, `should_` |
| Una colección | plural |
| Un contador | `count` o `<entidad>_count` |
| Un importe | `amount_cents` (entero, unidad explícita) |
| Un tiempo | `timeout_ms`, `ttl_secs` |
| Una fecha | `created_at`, `updated_at`, `deleted_at` |
| Un identificador | `<entidad>_id` |
| Una función que convierte | `to_` / `into_` (Rust), `toX` (Java/TS) |
| Una función que valida | `is_valid`, `validate_<x>` |
| Una función que construye | `build_`, `from_`, `new` |
| Un handler de evento | `handle<Evento>` / `on<Evento>` |
| Un hook | `use<Nombre>` |
| Un componente | `<Función>` en `PascalCase` |
| Un servicio | `<Dominio>Service` |
| Un repositorio | `<Dominio>Repository` |
| Un puerto | nombre del dominio, sin sufijo técnico |

### 13.11. Palabras a evitar

| Palabra | Por qué | Alternativa |
|---|---|---|
| `data`, `info` | No dicen nada | El dominio concreto (`vault`, `session`) |
| `manager` | Oculta responsabilidades | `Service`, `Repository`, `Coordinator` |
| `helper`, `util` | Cajón desastre | Función con nombre de lo que hace |
| `common`, `base`, `core` | Módulo sin límite | Dividir por dominio |
| `misc`, `temp`, `tmp` | Deuda disfrazada | Nombre real o borrar |
| `foo`, `bar`, `baz` | Solo válido en ejemplos | Nombre del dominio |
| `doSomething`, `process` | Verbo vacío | Verbo concreto (`sync`, `decrypt`) |
| `I` + interfaz | Ruido | Sin prefijo |
| `Impl` | Detalle de implementación | Tecnología (`Jpa`, `File`, `Http`) |
| `get_` (Rust) | No idiomático | Nombre directo |

### 13.12. Verificación

| Regla | Cómo se comprueba |
|---|---|
| Rust idiomático | `cargo clippy` con `non_snake_case`, `non_camel_case_types`, `upper_case_acronyms` |
| Java idiomático | Checkstyle (`TypeName`, `MethodName`, `ConstantName`, `LocalVariableName`) |
| TypeScript idiomático | ESLint `@typescript-eslint/naming-convention` |
| React | `eslint-plugin-react-hooks` (prefijo `use`) |
| Angular | `@angular-eslint` + schematics |
| Svelte | `eslint-plugin-svelte` + convención de rutas |
| Consistencia entre capas | Test de contrato con JSON dorado |

Configuración mínima de `@typescript-eslint/naming-convention`:

```jsonc
{
  "@typescript-eslint/naming-convention": [
    "error",
    { "selector": "variable", "format": ["camelCase", "UPPER_SNAKE_CASE"] },
    { "selector": "function", "format": ["camelCase"] },
    { "selector": "typeLike", "format": ["PascalCase"] },
    { "selector": "interface", "format": ["PascalCase"], "custom": { "regex": "^I", "match": false } },
    { "selector": "variable", "types": ["boolean"], "format": ["camelCase"], "prefix": ["is", "has", "can", "should"] }
  ]
}
```

---

## Anexo A — Comandos de referencia

**Rust**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo llvm-cov --workspace --summary-only
cargo audit
cargo tree -d
```

**Java**

```bash
./gradlew spotlessCheck
./gradlew check
./gradlew jacocoTestCoverageVerification
./gradlew dependencyCheckAnalyze
```

**Tauri**

```bash
pnpm svelte-check
pnpm vite build
cargo check --manifest-path src-tauri/Cargo.toml
```

---

## Anexo B — Glosario

| Término | Definición |
|---|---|
| Puerto | Interfaz que el dominio necesita y la infraestructura implementa |
| Adaptador | Implementación concreta de un puerto |
| Contrato | Tipo versionado que define una frontera |
| Gate | Verificación automática que bloquea el merge |
| Ratchet | Regla de que el listón solo sube |
| Snapshot | Salida congelada de comportamiento para detectar regresiones |
| ADR | Registro de decisión de arquitectura |
| Frontera de confianza | Punto donde los datos pasan de no confiables a confiables |

---

*Fin del documento.*
