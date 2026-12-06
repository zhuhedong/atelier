//! `DbError`: the crate-wide error type. Messages never carry credential values (only key names).

use crate::driver_hub::HubError;
use crate::safety::guard::SafetyReason;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),
    #[error("connection not found: {0}")]
    ConnectionNotFound(String),
    #[error("invalid connection: {0}")]
    InvalidConnection(String),
    #[error(
        "credential field `{0}` must not be stored in plaintext; store a vault reference in `{0}_secret_id`"
    )]
    PlaintextSecret(String),
    #[error("secret error: {0}")]
    Secret(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error(transparent)]
    Hub(#[from] HubError),
    #[error("blocked by safety policy: {0:?}")]
    Blocked(Vec<SafetyReason>),
    #[error("confirmation required: {0:?}")]
    NeedsConfirmation(Vec<SafetyReason>),
}
