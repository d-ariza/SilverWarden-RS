use crate::handlers::session::{
    handle_pin_set_value, handle_set_session_params, SessionUpdate, AGENT_KDF_MEMORY_KIB,
};
use crate::handlers::sync::populate_keyring;
use crate::state::AgentState;
use crate::AgentError;
use std::time::Duration;
use sw_ipc::dto::{LoginRequest, LoginResult};
use sw_systemauth::{CallingContext, SessionType};
use zeroize::Zeroizing;

/// Handles `Request::Login`.
///
/// Performs the full HTTP login against Bitwarden/Vaultwarden (password or API
/// key), optionally completes a 2FA challenge, and persists the resulting
/// session encrypted with the SilverWarden PIN.
pub async fn handle_login(
    state: &mut AgentState,
    ctx: &CallingContext,
    mut req: LoginRequest,
) -> Result<LoginResult, AgentError> {
    let email = req.email.trim().to_string();
    if email.is_empty() {
        return Err(AgentError::Validation(
            "El email no puede estar vacío".to_string(),
        ));
    }

    // Take the password out of the request so the original `String` is emptied
    // and zeroized when `password` goes out of scope.
    let password = Zeroizing::new(std::mem::take(&mut req.password));
    if password.is_empty() {
        return Err(AgentError::Validation(
            "La contraseña maestra no puede estar vacía".to_string(),
        ));
    }

    // 1. Resolve server URLs (an explicit server overrides the stored config).
    if let Some(server) = req
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (identity_url, api_url, notifications_url) = sw_config::derive_server_urls(server);
        state.services.config.identity_url = identity_url;
        state.services.config.api_url = api_url;
        state.services.config.notifications_url = notifications_url;
    }
    if let Some(insecure) = req.danger_accept_invalid_certs {
        state.services.config.danger_accept_invalid_certs = insecure;
    }

    let client = sw_bitwarden_api::AuthenticatedClient::from_token_with_options(
        &state.services.config.identity_url,
        &state.services.config.api_url,
        Default::default(),
        state.services.config.danger_accept_invalid_certs,
    );
    let device_uuid = state.services.config.device_uuid.clone();

    // 2. Email 2FA code resend.
    if req.send_email_code {
        client
            .send_two_factor_email_login(&email, &device_uuid)
            .await
            .map_err(map_api_error)?;
        return Ok(LoginResult {
            status: "two_factor_required".to_string(),
            user: email,
            two_factor_required: true,
            providers: vec![1],
            two_factor_token: req.two_factor_token,
            email_sent: true,
        });
    }

    // 3. Complete 2FA, API key login, or password login.
    let login_result = if let Some(code) = req
        .two_factor_code
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        let token = req
            .two_factor_token
            .as_deref()
            .ok_or_else(|| AgentError::Validation("Falta el token de desafío 2FA".to_string()))?;
        let provider = req.two_factor_provider.unwrap_or(0);
        match client
            .complete_2fa(
                &email,
                password.as_str(),
                token,
                code,
                provider,
                &device_uuid,
            )
            .await
        {
            // A rejected code is a user error, not a server outage.
            Err(sw_bitwarden_api::ApiError::Status { status, .. })
                if status.as_u16() == 400 || status.as_u16() == 401 =>
            {
                return Err(AgentError::Unauthorized(
                    "El código de verificación no es válido o ha caducado.".to_string(),
                ));
            }
            other => other,
        }
    } else if req.apikey {
        let client_id = req
            .client_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AgentError::Validation("Falta client_id".to_string()))?;
        let client_secret = req
            .client_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AgentError::Validation("Falta client_secret".to_string()))?;
        client
            .login_api_key(
                client_id,
                client_secret,
                &email,
                password.as_str(),
                &device_uuid,
            )
            .await
    } else {
        client.login(&email, password.as_str(), &device_uuid).await
    };

    // 4. A 2FA challenge is not an error: return the challenge to the GUI.
    let (token, sym_key_bytes) = match login_result {
        Ok(pair) => pair,
        Err(sw_bitwarden_api::ApiError::TwoFactorRequired { providers, token }) => {
            return Ok(LoginResult {
                status: "two_factor_required".to_string(),
                user: email,
                two_factor_required: true,
                providers,
                two_factor_token: Some(token),
                email_sent: false,
            });
        }
        Err(err) => return Err(map_api_error(err)),
    };

    // 5. Validate the symmetric key before storing it.
    sw_crypto::SymmetricKey::from_bytes(&sym_key_bytes)
        .map_err(|e| AgentError::ServerError(format!("Clave simétrica inválida: {e}")))?;

    // 6. Resolve the config key (PIN) and persist the session encrypted.
    let config_key = resolve_config_key(state, req.pin.as_deref())?;

    state
        .services
        .config
        .set_token(&token, &config_key)
        .map_err(|e| AgentError::ServerError(format!("No se pudo guardar el token: {e}")))?;
    state
        .services
        .config
        .set_user_symmetric_key(&sym_key_bytes, &config_key)
        .map_err(|e| {
            AgentError::ServerError(format!("No se pudo guardar la clave simétrica: {e}"))
        })?;

    if req.apikey {
        if let (Some(client_id), Some(client_secret)) =
            (req.client_id.as_deref(), req.client_secret.as_deref())
        {
            let _ = state.services.config.set_client_id(client_id, &config_key);
            let _ = state
                .services
                .config
                .set_client_secret(client_secret, &config_key);
        }
    }

    // 7. Unlock the in-memory state and create sessions.
    state.session.is_locked = false;
    state
        .session
        .sessions
        .create_session(ctx, SessionType::Pin, Duration::from_secs(3600));
    state
        .session
        .sessions
        .create_session(ctx, SessionType::AccessVault, Duration::from_secs(3600));

    // 8. Reuse the session update path: sets `api_client`, unlocks the vault
    //    agent and saves the config file.
    let token_value =
        serde_json::to_value(&token).map_err(|e| AgentError::ServerError(e.to_string()))?;
    use base64::Engine;
    let b64_sym_key = base64::engine::general_purpose::STANDARD.encode(&sym_key_bytes);

    let encrypted_token = state.services.config.encrypted_token.clone();
    let encrypted_user_symmetric_key = state.services.config.encrypted_user_symmetric_key.clone();
    let identity_url = state.services.config.identity_url.clone();
    let api_url = state.services.config.api_url.clone();
    let notifications_url = state.services.config.notifications_url.clone();
    let danger_accept_invalid_certs = state.services.config.danger_accept_invalid_certs;

    let params = SessionUpdate {
        token: Some(&token_value),
        encrypted_token: Some(encrypted_token.as_str()),
        encrypted_user_symmetric_key: Some(encrypted_user_symmetric_key.as_str()),
        user_symmetric_key: Some(b64_sym_key.as_str()),
        identity_url: Some(identity_url.as_str()),
        api_url: Some(api_url.as_str()),
        notifications_url: Some(notifications_url.as_str()),
        danger_accept_invalid_certs: Some(danger_accept_invalid_certs),
    };
    handle_set_session_params(state, params).await?;

    // 9. Populate the keyring so vault/SSH operations work immediately.
    if let Some(sym_key) = state.services.vault_agent.get_symmetric_key().await {
        populate_keyring(
            &state.security.keyring,
            state.services.vault_agent.vault(),
            &sym_key,
        )
        .await;
    }

    Ok(LoginResult {
        status: "logged_in".to_string(),
        user: email,
        two_factor_required: false,
        providers: Vec::new(),
        two_factor_token: None,
        email_sent: false,
    })
}

/// Resolves the 32-byte config key used to encrypt the persisted session.
fn resolve_config_key(state: &mut AgentState, pin: Option<&str>) -> Result<[u8; 32], AgentError> {
    if state.session.has_pin {
        if let Some(pin) = pin.filter(|p| !p.is_empty()) {
            return state
                .services
                .config
                .unlock_with_params(pin, AGENT_KDF_MEMORY_KIB)
                .map_err(|_| AgentError::InvalidPin);
        }
        return state.security.pin_cache.get().ok_or_else(|| {
            AgentError::Validation("Introduce tu PIN para guardar la sesión".to_string())
        });
    }

    if let Some(pin) = pin.filter(|p| !p.is_empty()) {
        let _ = handle_pin_set_value(state, pin)?;
        return state.security.pin_cache.get().ok_or_else(|| {
            AgentError::ServerError("No se pudo cachear la clave del PIN".to_string())
        });
    }

    sw_config::derive_config_key_with_params(
        "",
        &state.services.config.device_uuid,
        AGENT_KDF_MEMORY_KIB,
    )
    .map_err(|e| AgentError::ServerError(format!("Error derivando la clave: {e}")))
}

/// Maps `ApiError` to the agent taxonomy without leaking HTTP response bodies.
fn map_api_error(err: sw_bitwarden_api::ApiError) -> AgentError {
    use sw_bitwarden_api::ApiError;
    match err {
        ApiError::InvalidCredentials => AgentError::Unauthorized(
            "Credenciales inválidas. Comprueba el correo y la contraseña maestra.".to_string(),
        ),
        ApiError::RateLimitExceeded => AgentError::RateLimit,
        ApiError::TwoFactorRequired { .. } => {
            AgentError::Other("2FA requerido sin token de desafío".to_string())
        }
        ApiError::Auth(_) | ApiError::Status { .. } => AgentError::ServerError(
            "No se pudo iniciar sesión contra el servidor. Revisa la URL y el estado del servidor."
                .to_string(),
        ),
        other => AgentError::Other(other.to_string()),
    }
}
