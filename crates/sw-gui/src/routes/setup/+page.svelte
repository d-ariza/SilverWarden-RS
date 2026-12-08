<script lang="ts">
  import { onMount } from "svelte";
  import { goto } from "$app/navigation";
  import {
    Shield,
    Server,
    Mail,
    Lock,
    Eye,
    EyeOff,
    Info,
    WifiOff,
    AlertCircle,
    RefreshCw,
    ArrowLeft,
  } from "lucide-svelte";
  import { agent } from "$lib/api/agent";
  import { vaultState } from "$lib/state/vault.svelte";
  import type { LoginRequest } from "$lib/types/generated/LoginRequest";

  type Step = "credentials" | "two-factor";

  let serverUrl = $state("https://vault.bitwarden.com");
  let email = $state("");
  let masterPassword = $state("");
  let pin = $state("");
  let confirmPin = $state("");
  let showPassword = $state(false);
  let useApiKey = $state(false);
  let clientId = $state("");
  let clientSecret = $state("");
  let showClientSecret = $state(false);
  let infoMessage = $state("");
  let errorMessage = $state("");
  let isChecking = $state(false);
  let isSubmitting = $state(false);

  let step = $state<Step>("credentials");
  let twoFactorProviders = $state<number[]>([]);
  let twoFactorToken = $state("");
  let twoFactorCode = $state("");
  let twoFactorProvider = $state(0);
  let emailSent = $state(false);

  let hasPin = $state(false);
  let pinCached = $state(false);
  let needsPin = $derived(!pinCached);

  function baseRequest(): LoginRequest {
    return {
      email: email.trim(),
      password: masterPassword,
      server: serverUrl.trim() || null,
      apikey: useApiKey,
      client_id: useApiKey ? clientId.trim() : null,
      client_secret: useApiKey ? clientSecret : null,
      pin: needsPin ? pin : null,
      two_factor_provider: null,
      two_factor_code: null,
      two_factor_token: null,
      send_email_code: false,
      danger_accept_invalid_certs: null,
    };
  }

  function validateCredentials(): string {
    if (!serverUrl.trim()) return "Introduce la URL del servidor.";
    if (!email.trim()) return "Introduce tu correo electrónico.";
    if (!masterPassword) return "Introduce tu contraseña maestra.";
    if (needsPin) {
      if (pin.length < 4) return "El PIN debe tener al menos 4 caracteres.";
      if (!hasPin && pin !== confirmPin) {
        return "El PIN y su confirmación no coinciden.";
      }
    }
    if (useApiKey) {
      if (!clientId.trim()) return "Introduce el client_id de la API key.";
      if (!clientSecret) return "Introduce el client_secret de la API key.";
    }
    return "";
  }

  async function finishLogin() {
    await vaultState.refreshStatus();
    if (vaultState.stateName === "unlocked") {
      await vaultState.sync().catch(() => {
        // El login es válido aunque el sync falle; la bóveda puede reintentarlo.
      });
    }
    masterPassword = "";
    pin = "";
    confirmPin = "";
    twoFactorCode = "";
    twoFactorToken = "";
    await goto("/vault");
  }

  async function refreshConnection() {
    isChecking = true;
    try {
      const status = await vaultState.refreshStatus();
      if (status.state === "unlocked" || status.state === "syncing") {
        await goto("/vault");
        return;
      }
      if (status.state !== "disconnected" && status.state !== "error") {
        try {
          const [agentStatus, cfg] = await Promise.all([
            agent.getStatus(),
            agent.getConfig(),
          ]);
          hasPin = agentStatus.has_pin;
          pinCached = agentStatus.pin_cached;
          if (cfg.api_url) {
            serverUrl = cfg.api_url;
          }
        } catch {
          // Si no hay config previa cargable, mantener el valor por defecto.
        }
      }
    } finally {
      isChecking = false;
    }
  }

  async function handleSubmit() {
    errorMessage = "";
    infoMessage = "";
    const validation = validateCredentials();
    if (validation) {
      errorMessage = validation;
      return;
    }

    isSubmitting = true;
    try {
      const res = await agent.login(baseRequest());
      if (res.two_factor_required) {
        twoFactorProviders = res.providers ?? [];
        twoFactorToken = res.two_factor_token ?? "";
        twoFactorProvider = twoFactorProviders.includes(0)
          ? 0
          : (twoFactorProviders[0] ?? 0);
        emailSent = res.email_sent;
        step = "two-factor";
        return;
      }
      await finishLogin();
    } catch (e) {
      errorMessage = String(e);
    } finally {
      isSubmitting = false;
    }
  }

  async function handleTwoFactorSubmit() {
    if (!twoFactorCode.trim()) {
      errorMessage = "Introduce el código de verificación.";
      return;
    }
    errorMessage = "";
    infoMessage = "";
    isSubmitting = true;
    try {
      const res = await agent.login({
        ...baseRequest(),
        two_factor_provider: twoFactorProvider,
        two_factor_code: twoFactorCode.trim(),
        two_factor_token: twoFactorToken,
      });
      if (res.two_factor_required) {
        errorMessage =
          "El código no es válido o ha caducado. Inténtalo de nuevo.";
        return;
      }
      await finishLogin();
    } catch (e) {
      errorMessage = String(e);
    } finally {
      isSubmitting = false;
    }
  }

  async function handleSendEmail() {
    errorMessage = "";
    infoMessage = "";
    isSubmitting = true;
    try {
      const res = await agent.login({
        ...baseRequest(),
        two_factor_token: twoFactorToken,
        send_email_code: true,
      });
      emailSent = res.email_sent;
      if (res.email_sent) {
        infoMessage = "Código enviado a tu correo electrónico.";
      } else {
        errorMessage = "No se pudo enviar el código por email.";
      }
    } catch (e) {
      errorMessage = String(e);
    } finally {
      isSubmitting = false;
    }
  }

  function backToCredentials() {
    step = "credentials";
    twoFactorCode = "";
    errorMessage = "";
    infoMessage = "";
  }

  onMount(() => {
    refreshConnection();
  });
</script>

<div class="setup-container">
  <div class="card">
    <div class="card-header">
      <div class="title-row">
        <Shield size={28} color="var(--color-primary)" />
        <h1>Bienvenido a SilverWarden</h1>
      </div>
      <p class="subtitle">Conecta tu cuenta de Bitwarden o Vaultwarden</p>
    </div>

    {#if isChecking}
      <div class="info-banner" role="status" aria-live="polite">
        <RefreshCw size={18} class="spin" />
        <div class="info-text">
          <p>Comprobando estado del agente...</p>
        </div>
      </div>
    {:else if vaultState.status.state === "disconnected"}
      <div class="status-banner warning" role="alert">
        <WifiOff size={18} color="var(--color-warning)" />
        <div class="status-text">
          <strong>Agente desconectado</strong>
          <p>
            No se encontró <code>sw-agent</code>. Inicia el demonio antes de
            completar el acceso.
          </p>
        </div>
        <button
          type="button"
          class="retry-inline-btn"
          onclick={refreshConnection}
        >
          Reintentar
        </button>
      </div>
    {:else if vaultState.status.state === "error"}
      <div class="status-banner danger" role="alert">
        <AlertCircle size={18} color="var(--color-danger)" />
        <div class="status-text">
          <strong>Error del agente</strong>
          <p>{vaultState.status.message}</p>
        </div>
        <button
          type="button"
          class="retry-inline-btn"
          onclick={refreshConnection}
        >
          Reintentar
        </button>
      </div>
    {/if}

    {#if infoMessage}
      <div class="info-banner" role="alert">
        <Info size={18} class="info-icon" />
        <div class="info-text">
          <p>{infoMessage}</p>
        </div>
      </div>
    {/if}

    {#if errorMessage}
      <div class="status-banner danger" role="alert">
        <AlertCircle size={18} color="var(--color-danger)" />
        <div class="status-text">
          <strong>No se pudo iniciar sesión</strong>
          <p>{errorMessage}</p>
        </div>
      </div>
    {/if}

    {#if step === "credentials"}
      <form
        class="setup-form"
        onsubmit={(e) => {
          e.preventDefault();
          handleSubmit();
        }}
      >
        <div class="input-group">
          <label for="server-url">Servidor Bitwarden / Vaultwarden</label>
          <div class="input-wrapper">
            <Server size={16} class="input-icon" />
            <input
              id="server-url"
              type="url"
              bind:value={serverUrl}
              placeholder="https://vault.bitwarden.com"
              autocomplete="url"
              required
            />
          </div>
        </div>

        <div class="input-group">
          <label for="email-input">Correo Electrónico</label>
          <div class="input-wrapper">
            <Mail size={16} class="input-icon" />
            <input
              id="email-input"
              type="email"
              bind:value={email}
              placeholder="usuario@ejemplo.com"
              autocomplete="email"
              required
            />
          </div>
        </div>

        <div class="input-group">
          <label for="password-input">Contraseña Maestra</label>
          <div class="input-wrapper">
            <Lock size={16} class="input-icon" />
            <input
              id="password-input"
              type={showPassword ? "text" : "password"}
              bind:value={masterPassword}
              placeholder="Tu contraseña maestra..."
              autocomplete="current-password"
              required
            />
            <button
              type="button"
              class="toggle-btn"
              onclick={() => (showPassword = !showPassword)}
              aria-pressed={showPassword}
              aria-label="Mostrar contraseña"
              title={showPassword ? "Ocultar contraseña" : "Ver contraseña"}
            >
              {#if showPassword}
                <EyeOff size={16} />
              {:else}
                <Eye size={16} />
              {/if}
            </button>
          </div>
        </div>

        <div class="checkbox-row">
          <input id="use-api-key" type="checkbox" bind:checked={useApiKey} />
          <label for="use-api-key">Usar API key (client_id + client_secret)</label>
        </div>

        {#if useApiKey}
          <div class="input-group">
            <label for="client-id">Client ID</label>
            <div class="input-wrapper">
              <input
                id="client-id"
                type="text"
                bind:value={clientId}
                placeholder="user.xxxxxxxx-xxxx-..."
                autocomplete="off"
                required
              />
            </div>
          </div>

          <div class="input-group">
            <label for="client-secret">Client Secret</label>
            <div class="input-wrapper">
              <input
                id="client-secret"
                type={showClientSecret ? "text" : "password"}
                bind:value={clientSecret}
                placeholder="Tu client secret..."
                autocomplete="off"
                required
              />
              <button
                type="button"
                class="toggle-btn"
                onclick={() => (showClientSecret = !showClientSecret)}
                aria-pressed={showClientSecret}
                aria-label="Mostrar client secret"
              >
                {#if showClientSecret}
                  <EyeOff size={16} />
                {:else}
                  <Eye size={16} />
                {/if}
              </button>
            </div>
          </div>
        {/if}

        {#if needsPin}
          <div class="input-group">
            <label for="pin-input">
              {hasPin ? "PIN de SilverWarden" : "Crea un PIN de SilverWarden"}
            </label>
            <div class="input-wrapper">
              <Lock size={16} class="input-icon" />
              <input
                id="pin-input"
                type="password"
                bind:value={pin}
                placeholder={hasPin
                  ? "PIN para desbloquear la sesión"
                  : "Al menos 4 caracteres"}
                autocomplete="new-password"
                required
              />
            </div>
          </div>

          {#if !hasPin}
            <div class="input-group">
              <label for="pin-confirm">Confirma el PIN</label>
              <div class="input-wrapper">
                <Lock size={16} class="input-icon" />
                <input
                  id="pin-confirm"
                  type="password"
                  bind:value={confirmPin}
                  placeholder="Repite el PIN"
                  autocomplete="new-password"
                  required
                />
              </div>
            </div>
          {/if}
        {/if}

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" disabled={isSubmitting}>
            {isSubmitting ? "Conectando..." : "Iniciar Sesión"}
          </button>
        </div>
      </form>
    {:else}
      <form
        class="setup-form"
        onsubmit={(e) => {
          e.preventDefault();
          handleTwoFactorSubmit();
        }}
      >
        <div class="info-banner" role="status">
          <Info size={18} class="info-icon" />
          <div class="info-text">
            <p>Tu cuenta requiere verificación en dos pasos.</p>
          </div>
        </div>

        {#if twoFactorProviders.length > 1}
          <div class="input-group">
            <label for="2fa-provider">Método de verificación</label>
            <select id="2fa-provider" bind:value={twoFactorProvider}>
              {#each twoFactorProviders as provider}
                <option value={provider}>
                  {provider === 0
                    ? "Aplicación de autenticación (TOTP)"
                    : provider === 1
                      ? "Código por email"
                      : `Proveedor ${provider}`}
                </option>
              {/each}
            </select>
          </div>
        {/if}

        <div class="input-group">
          <label for="2fa-code">Código de verificación</label>
          <div class="input-wrapper">
            <Lock size={16} class="input-icon" />
            <input
              id="2fa-code"
              type="text"
              inputmode="numeric"
              bind:value={twoFactorCode}
              placeholder="Código de 6 dígitos"
              autocomplete="one-time-code"
              required
            />
          </div>
        </div>

        {#if twoFactorProviders.includes(1)}
          <button
            type="button"
            class="link-button"
            disabled={isSubmitting}
            onclick={handleSendEmail}
          >
            {emailSent ? "Reenviar código por email" : "Enviarme el código por email"}
          </button>
        {/if}

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" disabled={isSubmitting}>
            {isSubmitting ? "Verificando..." : "Verificar"}
          </button>
        </div>

        <button type="button" class="back-button" onclick={backToCredentials}>
          <ArrowLeft size={16} />
          Volver a las credenciales
        </button>
      </form>
    {/if}

    <div class="footer-links">
      <button type="button" class="link-button" onclick={() => goto("/login")}>
        Ya tengo SilverWarden configurado (Ir a Desbloqueo)
      </button>
    </div>
  </div>
</div>

<style>
  .setup-container {
    display: flex;
    justify-content: center;
    align-items: center;
    min-height: 70vh;
  }

  .card {
    background-color: var(--color-bg-alt);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-md);
    padding: var(--space-6);
    width: 100%;
    max-width: 480px;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .card-header {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .title-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .title-row h1 {
    margin: 0;
    font-size: var(--font-size-xl);
    color: var(--color-text);
  }

  .status-banner {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-3);
    background-color: var(--color-bg);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    font-size: var(--font-size-sm);
  }

  .status-banner.warning {
    border-color: var(--color-warning);
  }

  .status-banner.danger {
    border-color: var(--color-danger);
  }

  .status-text {
    flex: 1;
  }

  .status-text p {
    margin: var(--space-1) 0 0 0;
    color: var(--color-text-muted);
    line-height: 1.4;
  }

  .retry-inline-btn {
    padding: var(--space-1) var(--space-2);
    min-height: 32px;
    border-radius: var(--radius-md);
    border: 1px solid var(--color-border);
    background-color: var(--color-bg-alt);
    color: var(--color-text);
    font-family: inherit;
    font-size: var(--font-size-sm);
    cursor: pointer;
  }

  .retry-inline-btn:hover {
    background-color: var(--color-skeleton);
  }

  .subtitle {
    margin: 0;
    font-size: var(--font-size-sm);
    color: var(--color-text-muted);
  }

  .info-banner {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-3);
    background-color: color-mix(in srgb, var(--color-primary) 10%, transparent);
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-md);
    color: var(--color-text);
    font-size: var(--font-size-sm);
    line-height: 1.4;
  }

  .info-banner :global(.info-icon) {
    color: var(--color-primary);
    flex-shrink: 0;
    margin-top: 2px;
  }

  .info-text p {
    margin: 0;
  }

  .setup-form {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .input-group {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .input-group label {
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--color-text);
  }

  .input-wrapper {
    position: relative;
    display: flex;
    align-items: center;
  }

  .input-wrapper :global(.input-icon) {
    position: absolute;
    left: var(--space-3);
    color: var(--color-text-muted);
    pointer-events: none;
  }

  .input-wrapper input {
    width: 100%;
    box-sizing: border-box;
    padding: var(--space-2) var(--space-8) var(--space-2) var(--space-8);
    min-height: 40px;
    background-color: var(--color-bg);
    color: var(--color-text);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    font-size: var(--font-size-base);
    font-family: inherit;
    transition: border-color var(--transition-fast);
  }

  .input-wrapper input:focus-visible,
  .input-wrapper input:focus {
    outline: 2px solid var(--color-primary);
    outline-offset: 1px;
    border-color: var(--color-primary);
  }

  .toggle-btn {
    position: absolute;
    right: var(--space-2);
    top: 50%;
    transform: translateY(-50%);
    background: transparent;
    border: none;
    color: var(--color-text-muted);
    cursor: pointer;
    padding: var(--space-1);
    min-width: 32px;
    min-height: 32px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--radius-md);
    transition: color var(--transition-fast);
  }

  .toggle-btn:hover {
    color: var(--color-text);
  }

  .toggle-btn:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  .form-actions {
    margin-top: var(--space-2);
  }

  .checkbox-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--font-size-sm);
    color: var(--color-text);
  }

  .checkbox-row input {
    width: 16px;
    height: 16px;
    accent-color: var(--color-primary);
  }

  select {
    width: 100%;
    box-sizing: border-box;
    padding: var(--space-2);
    min-height: 40px;
    background-color: var(--color-bg);
    color: var(--color-text);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    font-size: var(--font-size-base);
    font-family: inherit;
  }

  select:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 1px;
    border-color: var(--color-primary);
  }

  .back-button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--space-1);
    background: transparent;
    border: none;
    color: var(--color-text-muted);
    font-size: var(--font-size-sm);
    font-family: inherit;
    cursor: pointer;
    padding: var(--space-1);
    min-height: 32px;
  }

  .back-button:hover {
    color: var(--color-text);
  }

  .back-button:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
    border-radius: var(--radius-sm);
  }

  .btn:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-2) var(--space-4);
    min-height: 40px;
    border-radius: var(--radius-md);
    font-size: var(--font-size-sm);
    font-family: inherit;
    font-weight: 500;
    cursor: pointer;
    transition: all var(--transition-fast);
    width: 100%;
  }

  .btn-primary {
    background-color: var(--color-primary);
    color: var(--color-primary-text);
    border: 1px solid var(--color-primary);
  }

  .btn-primary:hover {
    background-color: var(--color-primary-hover);
    border-color: var(--color-primary-hover);
  }

  .btn-primary:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  .footer-links {
    text-align: center;
    padding-top: var(--space-2);
    border-top: 1px solid var(--color-border);
  }

  .link-button {
    background: transparent;
    border: none;
    color: var(--color-primary);
    font-size: var(--font-size-sm);
    font-family: inherit;
    cursor: pointer;
    text-decoration: underline;
    transition: opacity var(--transition-fast);
  }

  .link-button:hover {
    opacity: 0.8;
  }

  .link-button:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
    border-radius: var(--radius-sm);
  }
</style>
