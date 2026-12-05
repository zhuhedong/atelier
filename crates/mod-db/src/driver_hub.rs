//! `DriverHub`: locate / hot-install / spawn `drv-*` Sidecars under `SidecarProcessGuard`,
//! handshake, strict serial request/response over stdio, timeouts and cancel-by-kill, credential
//! and tunnel injection, capability pre-checks, `HubError` and `codes`. Plan §2.1–2.3 and §3.2.2.
