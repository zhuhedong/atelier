//! Canonical HTTP error mapping matching RFC-07 §8.1 `ErrorCode`.

use atelier_sync_proto::{ApiErrorBody, ErrorCode};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::Value;

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub message: String,
    pub details: Option<Value>,
}

impl AppError {
    pub fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorCode::ErrBadRequest, msg)
    }

    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::ErrUnauthorized, msg)
    }

    pub fn device_revoked() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::ErrDeviceRevoked,
            "device has been revoked",
        )
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorCode::ErrForbidden, msg)
    }

    pub fn share_policy_denied(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorCode::ErrSharePolicyDenied, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorCode::ErrNotFound, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, ErrorCode::ErrConflict, msg)
    }

    pub fn stale_key_epoch(current_epoch: u32) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ErrorCode::ErrStaleKeyEpoch,
            format!("stale key_epoch; current scope epoch is {current_epoch}"),
        )
        .with_details(serde_json::json!({ "current_epoch": current_epoch }))
    }

    pub fn share_gone() -> Self {
        Self::new(
            StatusCode::GONE,
            ErrorCode::ErrShareGone,
            "share link expired, revoked, or exceeded view limit",
        )
    }

    pub fn quota_exceeded(used: i64, limit: i64) -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::ErrQuotaExceeded,
            "storage quota exceeded",
        )
        .with_details(serde_json::json!({ "used_bytes": used, "quota_bytes": limit }))
    }

    pub fn bulk_delete_confirm_required(
        challenge: String,
        delete_count: usize,
        active_count: usize,
    ) -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            ErrorCode::ErrBulkDeleteConfirmRequired,
            "bulk deletion safety circuit breaker triggered; user confirmation required",
        )
        .with_details(serde_json::json!({
            "confirm_challenge": challenge,
            "delete_count": delete_count,
            "active_count": active_count,
        }))
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::ErrRateLimited,
            "too many failed attempts; temporarily locked",
        )
        .with_details(serde_json::json!({ "retry_after_secs": retry_after_secs }))
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!("internal server error: {err}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::ErrInternal,
            "internal server error",
        )
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = ApiErrorBody {
            code: self.code,
            message: self.message,
            details: self.details,
        };
        (self.status, Json(body)).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;
