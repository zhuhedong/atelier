//! `DbDriverResponse::Error.code` vocabulary (plan §2.3). `mod_db::driver_hub::codes` mirrors it.

/// The driver does not implement this op.
pub const UNSUPPORTED: &str = "unsupported";
/// Missing/invalid parameters, multiple statements, malformed request frame.
pub const INVALID_REQUEST: &str = "invalid_request";
pub const CONNECTION_FAILED: &str = "connection_failed";
pub const AUTH_FAILED: &str = "auth_failed";
/// Engine-side execution error (message is the redacted engine error).
pub const QUERY_FAILED: &str = "query_failed";
/// A write was attempted while `read_only = true` (or `config.read_only`).
pub const READ_ONLY_VIOLATION: &str = "read_only_violation";
/// Driver-level hard block (KEYS, FLUSHALL, `$out`, dropDatabase, ...).
pub const BLOCKED_BY_POLICY: &str = "blocked_by_policy";
/// Staged edit optimistic-lock mismatch; the whole batch was rolled back.
pub const CONFLICT: &str = "conflict";
pub const NOT_FOUND: &str = "not_found";
/// A single row/response does not fit into `MAX_DRIVER_FRAME_BYTES`.
pub const FRAME_TOO_LARGE: &str = "frame_too_large";
pub const INTERNAL: &str = "internal";

/// Every code above, for cross-crate consistency tests.
pub const ALL: [&str; 11] = [
    UNSUPPORTED,
    INVALID_REQUEST,
    CONNECTION_FAILED,
    AUTH_FAILED,
    QUERY_FAILED,
    READ_ONLY_VIOLATION,
    BLOCKED_BY_POLICY,
    CONFLICT,
    NOT_FOUND,
    FRAME_TOO_LARGE,
    INTERNAL,
];
