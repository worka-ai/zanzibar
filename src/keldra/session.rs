use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use keldra::Connection;
use tokio::sync::RwLock;
use tonic::transport::Channel;
use tonic::{Code, Response, Status};

use super::error::Call;
use super::{
    KeldraRebacConfig, RebacError, StorageTenantId, require_token_tenant, validate_config,
};

const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(30);
const TOKEN_EXCHANGE_ATTEMPTS: u32 = 12;

/// Cloned engines multiplex operations on the same authenticated stream. A
/// refresh replaces the stream only for new calls. In-flight calls retain the
/// connection that started them.
struct Stream {
    connection: Connection,
    refresh_at: Instant,
    closed: AtomicBool,
}

impl Stream {
    fn usable(&self) -> bool {
        // The SDK can observe a peer close between operations, before a
        // caller has seen an error. Reopen only before dispatching new work.
        !self.closed.load(Ordering::Relaxed)
            && !self.connection.is_closed()
            && Instant::now() < self.refresh_at
    }
}

pub(super) enum KeldraSession {
    Managed(ManagedSession),
    Shared {
        connection: Connection,
        tenant: StorageTenantId,
    },
}

pub(super) struct ManagedSession {
    config: KeldraRebacConfig,
    channel: Channel,
    stream: RwLock<Arc<Stream>>,
}

impl KeldraSession {
    pub(super) async fn connect(config: KeldraRebacConfig) -> Result<Arc<Self>, RebacError> {
        validate_config(&config)?;
        let channel = keldra::connect_channel(&config.endpoint)
            .await
            .map_err(|error| RebacError::Keldra(format!("failed to connect to Keldra: {error}")))?;
        let stream = RwLock::new(ManagedSession::open(&config, &channel).await?);
        Ok(Arc::new(Self::Managed(ManagedSession {
            config,
            channel,
            stream,
        })))
    }

    pub(super) fn tenant(&self) -> &str {
        match self {
            Self::Managed(managed) => &managed.config.storage_tenant.0,
            Self::Shared { tenant, .. } => &tenant.0,
        }
    }

    pub(super) async fn call<T>(
        &self,
        call: Call<'_>,
        send: impl AsyncFnOnce(&Connection) -> Result<Response<T>, Status>,
    ) -> Result<T, RebacError> {
        let stream = match self {
            Self::Shared { connection, .. } => {
                return send(connection)
                    .await
                    .map(Response::into_inner)
                    .map_err(|status| call.error(status));
            }
            Self::Managed(managed) => managed.current().await?,
        };
        match send(&stream.connection).await {
            Ok(response) => Ok(response.into_inner()),
            Err(status) => {
                // Transport errors can leave the result of a write uncertain.
                // Reopen for a subsequent call, never retry this operation.
                if status.code() != Code::Unknown || status.details().is_empty() {
                    stream.closed.store(true, Ordering::Relaxed);
                }
                Err(call.error(status))
            }
        }
    }
}

impl ManagedSession {
    async fn open(
        config: &KeldraRebacConfig,
        channel: &Channel,
    ) -> Result<Arc<Stream>, RebacError> {
        let mut attempt = 0;
        let response = loop {
            match keldra::exchange_client_credentials(channel.clone(), &config.client_secret).await
            {
                Ok(response) => break response,
                Err(status)
                    if attempt + 1 < TOKEN_EXCHANGE_ATTEMPTS
                        && matches!(status.code(), Code::ResourceExhausted | Code::Unavailable) =>
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(125 * u64::from(attempt))).await;
                }
                Err(status) => return Err(Call::Connect.error(status)),
            }
        };
        if response.token_type != "Bearer"
            || response.access_token.trim().is_empty()
            || response.expires_in_seconds == 0
        {
            return Err(RebacError::Internal(
                "Keldra credential exchange returned an invalid bearer token".into(),
            ));
        }
        require_token_tenant(&response.access_token, &config.storage_tenant)?;
        let lifetime = Duration::from_secs(response.expires_in_seconds);
        let margin = TOKEN_REFRESH_MARGIN.min(lifetime / 4);
        let refresh_at = Instant::now()
            .checked_add(lifetime - margin)
            .ok_or_else(|| {
                RebacError::Internal(
                    "Keldra credential exchange returned an invalid lifetime".into(),
                )
            })?;
        let connection = Connection::open(channel.clone(), &response.access_token)
            .await
            .map_err(|status| Call::Connect.error(status))?;
        Ok(Arc::new(Stream {
            connection,
            refresh_at,
            closed: AtomicBool::new(false),
        }))
    }

    async fn current(&self) -> Result<Arc<Stream>, RebacError> {
        {
            let stream = self.stream.read().await;
            if stream.usable() {
                return Ok(Arc::clone(&stream));
            }
        }
        let mut stream = self.stream.write().await;
        if !stream.usable() {
            *stream = Self::open(&self.config, &self.channel).await?;
        }
        Ok(Arc::clone(&stream))
    }
}

#[cfg(test)]
mod tests;
