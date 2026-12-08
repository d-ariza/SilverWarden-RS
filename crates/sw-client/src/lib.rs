use std::path::{Path, PathBuf};
pub use sw_ipc::dto;
use sw_ipc::{read_message, write_message};
pub use sw_ipc::{Request, Response, SyncPayload};
use thiserror::Error;
use tokio::net::UnixStream;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ClientError {
    #[error("El agente no está corriendo o el socket no existe: {0}")]
    SocketNotFound(PathBuf),

    #[error("Error al conectar al socket '{0}': {1}")]
    ConnectionFailed(PathBuf, String),

    #[error("Error al enviar mensaje al agente: {0}")]
    SendFailed(String),

    #[error("Error al recibir respuesta del agente: {0}")]
    ReceiveFailed(String),

    #[error("Bóveda bloqueada")]
    Locked,

    #[error("PIN incorrecto")]
    InvalidPin,

    #[error("No encontrado: {0}")]
    NotFound(String),

    #[error("No autorizado: {0}")]
    Unauthorized(String),

    #[error("Error del servidor: {0}")]
    ServerError(String),

    #[error("Error de validación: {0}")]
    Validation(String),

    #[error("Demasiados intentos. Espera unos minutos o cambia de red.")]
    RateLimit,

    #[error("{message}")]
    AgentError { code: String, message: String },

    #[error("Error de E/S: {0}")]
    Io(String),
}

impl ClientError {
    pub fn from_agent_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        let code = code.into();
        let message = message.into();
        match code.to_ascii_lowercase().as_str() {
            "locked" => ClientError::Locked,
            "invalid_pin" => ClientError::InvalidPin,
            "not_found" => ClientError::NotFound(message),
            "unauthorized" => ClientError::Unauthorized(message),
            "server_error" => ClientError::ServerError(message),
            "validation" => ClientError::Validation(message),
            "rate_limit" => ClientError::RateLimit,
            "io" => ClientError::Io(message),
            _ => ClientError::AgentError { code, message },
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        ClientError::Io(e.to_string())
    }
}

impl From<sw_ipc::IpcError> for ClientError {
    fn from(e: sw_ipc::IpcError) -> Self {
        ClientError::ReceiveFailed(e.to_string())
    }
}

/// Facade client for communicating with the SilverWarden agent daemon over Unix Domain Socket.
#[derive(Clone, Debug)]
pub struct AgentClient {
    socket_path: PathBuf,
}

impl AgentClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Connects to the agent socket, returning an active connection.
    pub async fn connect(&self) -> Result<AgentConnection, ClientError> {
        if !self.socket_path.exists() {
            return Err(ClientError::SocketNotFound(self.socket_path.clone()));
        }

        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| ClientError::ConnectionFailed(self.socket_path.clone(), e.to_string()))?;

        Ok(AgentConnection { stream })
    }

    /// Single-shot request: opens a connection, sends the request, waits for response, and closes.
    pub async fn call(&self, request: Request) -> Result<Response, ClientError> {
        let mut conn = self.connect().await?;
        conn.send(request).await
    }

    /// Sends a command and deserializes the `ResponseData` payload into `T`, or returns an error.
    pub async fn call_ok<T: serde::de::DeserializeOwned>(
        &self,
        request: Request,
    ) -> Result<T, ClientError> {
        match self.call(request).await? {
            Response::Ok(data) => data.deserialize_into().map_err(ClientError::from),
            Response::Error { code, message } => Err(ClientError::from_agent_error(code, message)),
        }
    }

    // --- Typed convenience methods ---

    pub async fn status(&self) -> Result<Response, ClientError> {
        self.call(Request::Status).await
    }

    pub async fn unlock(&self, pin: Option<String>) -> Result<Response, ClientError> {
        self.call(Request::Unlock { pin }).await
    }

    pub async fn login(&self, request: sw_ipc::dto::LoginRequest) -> Result<Response, ClientError> {
        self.call(Request::Login(request)).await
    }

    pub async fn lock(&self) -> Result<Response, ClientError> {
        self.call(Request::Lock).await
    }

    pub async fn sync(&self) -> Result<Response, ClientError> {
        self.call(Request::Sync).await
    }

    pub async fn sync_data(&self, data: SyncPayload) -> Result<Response, ClientError> {
        self.call(Request::SyncData(data)).await
    }

    pub async fn list_logins(&self) -> Result<Response, ClientError> {
        self.call(Request::ListLogins).await
    }

    pub async fn get_login(&self, name: impl Into<String>) -> Result<Response, ClientError> {
        self.call(Request::GetLogin { name: name.into() }).await
    }

    pub async fn create_login(
        &self,
        name: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Response, ClientError> {
        self.call(Request::CreateLogin {
            name: name.into(),
            username: username.into(),
            password: password.into(),
        })
        .await
    }

    pub async fn delete_login(&self, name: impl Into<String>) -> Result<Response, ClientError> {
        self.call(Request::DeleteLogin { name: name.into() }).await
    }

    pub async fn list_ssh_keys(&self) -> Result<Response, ClientError> {
        self.call(Request::ListSshKeys).await
    }

    pub async fn pin_set(&self, pin: impl Into<String>) -> Result<Response, ClientError> {
        self.call(Request::PinSet { pin: pin.into() }).await
    }

    pub async fn pin_update(
        &self,
        old_pin: impl Into<String>,
        new_pin: impl Into<String>,
    ) -> Result<Response, ClientError> {
        self.call(Request::PinUpdate {
            old_pin: old_pin.into(),
            new_pin: new_pin.into(),
        })
        .await
    }
}

/// Active streaming connection to the agent daemon.
pub struct AgentConnection {
    stream: UnixStream,
}

impl AgentConnection {
    pub fn into_inner(self) -> UnixStream {
        self.stream
    }

    /// Sends a request over the connection and awaits the typed response.
    /// If the agent returns `Response::Error`, converts it to `ClientError::AgentError`.
    pub async fn send(&mut self, request: Request) -> Result<Response, ClientError> {
        write_message(&mut self.stream, &request)
            .await
            .map_err(|e| ClientError::SendFailed(e.to_string()))?;

        let response: Response = read_message(&mut self.stream)
            .await
            .map_err(|e| ClientError::ReceiveFailed(e.to_string()))?;

        match response {
            Response::Ok(_) => Ok(response),
            Response::Error { code, message } => Err(ClientError::from_agent_error(code, message)),
        }
    }

    /// Sends a request and deserializes the success payload directly into `T`.
    pub async fn send_ok<T: serde::de::DeserializeOwned>(
        &mut self,
        request: Request,
    ) -> Result<T, ClientError> {
        match self.send(request).await? {
            Response::Ok(data) => data.deserialize_into().map_err(ClientError::from),
            Response::Error { code, message } => Err(ClientError::from_agent_error(code, message)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn test_client_socket_not_found() {
        let non_existent = PathBuf::from("/tmp/non_existent_sw_client_socket.sock");
        let client = AgentClient::new(&non_existent);
        assert_eq!(client.socket_path(), non_existent.as_path());

        let res = client.call(Request::Status).await;
        assert_eq!(res, Err(ClientError::SocketNotFound(non_existent)));
    }

    #[tokio::test]
    async fn test_client_connection_receive_failed_on_server_drop() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("drop.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let client = AgentClient::new(&socket_path);
        let res = client.call(Request::Status).await;
        assert!(matches!(res, Err(ClientError::ReceiveFailed(_))));
    }

    #[tokio::test]
    async fn test_client_call_ok_and_agent_error() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let req: Request = read_message(&mut stream).await.unwrap();
                match req {
                    Request::Status => {
                        let resp = Response::ok(dto::AgentStatus {
                            locked: false,
                            ..Default::default()
                        });
                        write_message(&mut stream, &resp).await.unwrap();
                    }
                    Request::Lock => {
                        let resp = Response::Error {
                            code: "LOCKED".into(),
                            message: "Already locked".into(),
                        };
                        write_message(&mut stream, &resp).await.unwrap();
                    }
                    _ => {}
                }
            }
        });

        let client = AgentClient::new(&socket_path);

        // Success call
        let status: dto::AgentStatus = client.call_ok(Request::Status).await.unwrap();
        assert!(!status.locked);

        // Error call
        let err = client.call(Request::Lock).await.unwrap_err();
        assert_eq!(err, ClientError::Locked);

        // Generic error mapping
        assert_eq!(
            ClientError::from_agent_error("CUSTOM_CODE", "Something custom"),
            ClientError::AgentError {
                code: "CUSTOM_CODE".into(),
                message: "Something custom".into(),
            }
        );
    }

    #[tokio::test]
    async fn test_client_typed_convenience_methods() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("typed.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let req: Request = read_message(&mut stream).await.unwrap();
                let resp = match req {
                    Request::Status => Response::ok(serde_json::json!({ "status": "ok" })),
                    Request::ListLogins => Response::ok(Vec::<dto::LoginSummary>::new()),
                    Request::GetLogin { name } => Response::ok(serde_json::json!({ "name": name })),
                    _ => Response::ok(serde_json::json!({})),
                };
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        assert!(client.status().await.is_ok());
        assert!(client.list_logins().await.is_ok());
        let get_res = client.get_login("github").await.unwrap();
        let val: serde_json::Value = get_res.unwrap_ok().unwrap().deserialize_into().unwrap();
        assert_eq!(val["name"], "github");
    }

    #[test]
    fn test_from_agent_error_all_codes() {
        assert_eq!(
            ClientError::from_agent_error("locked", "vault locked"),
            ClientError::Locked
        );
        assert_eq!(
            ClientError::from_agent_error("invalid_pin", "bad pin"),
            ClientError::InvalidPin
        );
        assert_eq!(
            ClientError::from_agent_error("not_found", "item missing"),
            ClientError::NotFound("item missing".into())
        );
        assert_eq!(
            ClientError::from_agent_error("unauthorized", "denied"),
            ClientError::Unauthorized("denied".into())
        );
        assert_eq!(
            ClientError::from_agent_error("server_error", "upstream 500"),
            ClientError::ServerError("upstream 500".into())
        );
        assert_eq!(
            ClientError::from_agent_error("validation", "empty field"),
            ClientError::Validation("empty field".into())
        );
        assert_eq!(
            ClientError::from_agent_error("rate_limit", "too many attempts"),
            ClientError::RateLimit
        );
        assert_eq!(
            ClientError::from_agent_error("io", "disk full"),
            ClientError::Io("disk full".into())
        );
        assert_eq!(
            ClientError::from_agent_error("CUSTOM", "custom detail"),
            ClientError::AgentError {
                code: "CUSTOM".into(),
                message: "custom detail".into(),
            }
        );
    }

    #[test]
    fn test_from_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broken");
        let err = ClientError::from(io_err);
        assert!(matches!(err, ClientError::Io(msg) if msg.contains("pipe broken")));
    }

    #[test]
    fn test_from_ipc_error() {
        let err = ClientError::from(sw_ipc::IpcError::UnexpectedEof);
        assert!(matches!(err, ClientError::ReceiveFailed(msg) if msg.contains("end of stream")));
    }

    #[tokio::test]
    async fn test_connect_socket_not_found() {
        let temp_dir = tempfile::tempdir().unwrap();
        let missing = temp_dir.path().join("missing.sock");
        let client = AgentClient::new(&missing);
        let res = client.connect().await;
        assert!(matches!(res, Err(ClientError::SocketNotFound(p)) if p == missing));
    }

    #[tokio::test]
    async fn test_connect_connection_failed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let stale_path = temp_dir.path().join("stale.sock");
        {
            let _listener = UnixListener::bind(&stale_path).unwrap();
        }
        assert!(stale_path.exists());

        let client = AgentClient::new(&stale_path);
        let res = client.connect().await;
        assert!(matches!(res, Err(ClientError::ConnectionFailed(p, _)) if p == stale_path));
    }

    #[tokio::test]
    async fn test_send_send_failed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("send_fail.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
                let _ = closed_tx.send(());
            }
        });

        let client = AgentClient::new(&socket_path);
        let mut conn = client.connect().await.unwrap();
        closed_rx.await.unwrap();

        let res = conn.send(Request::Status).await;
        assert!(matches!(res, Err(ClientError::SendFailed(_))));
    }

    #[tokio::test]
    async fn test_send_receive_failed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("recv_fail.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                drop(stream);
            }
        });

        let client = AgentClient::new(&socket_path);
        let mut conn = client.connect().await.unwrap();
        let res = conn.send(Request::Status).await;
        assert!(matches!(res, Err(ClientError::ReceiveFailed(_))));
    }

    #[tokio::test]
    async fn test_call_agent_error() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("call_err.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                let resp = Response::error("unauthorized", "session expired");
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        let err = client.call(Request::Status).await.unwrap_err();
        assert_eq!(err, ClientError::Unauthorized("session expired".into()));
    }

    #[tokio::test]
    async fn test_call_ok_success() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("call_ok.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                let resp = Response::ok(dto::AgentStatus {
                    locked: true,
                    has_pin: true,
                    ..Default::default()
                });
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        let status: dto::AgentStatus = client.call_ok(Request::Status).await.unwrap();
        assert!(status.locked);
        assert!(status.has_pin);
    }

    #[tokio::test]
    async fn test_call_ok_error() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("call_ok_err.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                let resp = Response::error("invalid_pin", "wrong pin");
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        let err = client
            .call_ok::<dto::AgentStatus>(Request::Unlock {
                pin: Some("0000".into()),
            })
            .await
            .unwrap_err();
        assert_eq!(err, ClientError::InvalidPin);
    }

    #[tokio::test]
    async fn test_typed_convenience_methods() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("convenience.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        let server = tokio::spawn(async move {
            for _ in 0..9 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req: Request = read_message(&mut stream).await.unwrap();
                tx.send(req).unwrap();
                let resp = Response::ok(serde_json::json!({ "ok": true }));
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        assert!(client.unlock(Some("1234".into())).await.unwrap().is_ok());
        assert!(client.lock().await.unwrap().is_ok());
        assert!(client.sync().await.unwrap().is_ok());
        assert!(client
            .sync_data(SyncPayload::default())
            .await
            .unwrap()
            .is_ok());
        assert!(client
            .create_login("GitHub", "alice", "s3cr3t")
            .await
            .unwrap()
            .is_ok());
        assert!(client.delete_login("GitHub").await.unwrap().is_ok());
        assert!(client.list_ssh_keys().await.unwrap().is_ok());
        assert!(client.pin_set("1234").await.unwrap().is_ok());
        assert!(client.pin_update("1234", "5678").await.unwrap().is_ok());

        server.await.unwrap();

        let mut received = Vec::new();
        while let Ok(req) = rx.try_recv() {
            received.push(req);
        }
        assert_eq!(
            received,
            vec![
                Request::Unlock {
                    pin: Some("1234".into()),
                },
                Request::Lock,
                Request::Sync,
                Request::SyncData(SyncPayload::default()),
                Request::CreateLogin {
                    name: "GitHub".into(),
                    username: "alice".into(),
                    password: "s3cr3t".into(),
                },
                Request::DeleteLogin {
                    name: "GitHub".into(),
                },
                Request::ListSshKeys,
                Request::PinSet { pin: "1234".into() },
                Request::PinUpdate {
                    old_pin: "1234".into(),
                    new_pin: "5678".into(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn test_into_inner() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("into_inner.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
        });

        let client = AgentClient::new(&socket_path);
        let conn = client.connect().await.unwrap();
        let stream: UnixStream = conn.into_inner();
        assert!(stream.peer_addr().is_ok());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_send_ok_success() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("send_ok.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                let resp = Response::ok(dto::AgentStatus {
                    locked: false,
                    logged_in: true,
                    ..Default::default()
                });
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        let mut conn = client.connect().await.unwrap();
        let status: dto::AgentStatus = conn.send_ok(Request::Status).await.unwrap();
        assert!(!status.locked);
        assert!(status.logged_in);
    }

    #[tokio::test]
    async fn test_send_ok_error() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("send_ok_err.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _req: Request = read_message(&mut stream).await.unwrap();
                let resp = Response::error("not_found", "login missing");
                write_message(&mut stream, &resp).await.unwrap();
            }
        });

        let client = AgentClient::new(&socket_path);
        let mut conn = client.connect().await.unwrap();
        let err = conn
            .send_ok::<dto::LoginDetail>(Request::GetLogin {
                name: "unknown".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err, ClientError::NotFound("login missing".into()));
    }

    #[tokio::test]
    async fn test_login_convenience_method() {
        let temp_dir = tempfile::tempdir().unwrap();
        let socket_path = temp_dir.path().join("login.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req: Request = read_message(&mut stream).await.unwrap();
            let _ = tx.send(req);
            let resp = Response::ok(dto::LoginResult {
                status: "logged_in".into(),
                user: "user@example.com".into(),
                two_factor_required: false,
                providers: Vec::new(),
                two_factor_token: None,
                email_sent: false,
            });
            write_message(&mut stream, &resp).await.unwrap();
        });

        let client = AgentClient::new(&socket_path);
        let request = dto::LoginRequest {
            email: "user@example.com".into(),
            password: "master-password".into(),
            server: None,
            apikey: false,
            client_id: None,
            client_secret: None,
            pin: Some("1234".into()),
            two_factor_provider: None,
            two_factor_code: None,
            two_factor_token: None,
            send_email_code: false,
            danger_accept_invalid_certs: None,
        };

        let response = client.login(request.clone()).await.unwrap();
        assert!(response.is_ok());
        assert_eq!(rx.await.unwrap(), Request::Login(request));
    }
}
