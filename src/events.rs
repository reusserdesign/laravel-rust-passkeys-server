//! The events the package dispatches, generic over your user type.
//!
//! Listen for them in `src/app.rs` with your user type:
//!
//! ```ignore
//! use laravel::event::Event;
//! use laravel_passkeys::events::PasskeyRegistered;
//!
//! Application::configure().with_events(|events, _| {
//!     events.listen(async |event: Event<PasskeyRegistered<User>>| {
//!         tracing::info!(user = event.user.id, passkey = event.passkey.name, "passkey registered");
//!     });
//! })
//! ```

use crate::Passkey;

/// A user registered a new passkey.
#[derive(Debug, Clone)]
pub struct PasskeyRegistered<U> {
    /// The passkey's owner.
    pub user: U,
    /// The new passkey.
    pub passkey: Passkey,
}

/// A user proved a passkey, to log in or to confirm their password.
#[derive(Debug, Clone)]
pub struct PasskeyVerified<U> {
    /// The passkey's owner.
    pub user: U,
    /// The passkey, before its use was recorded.
    pub passkey: Passkey,
}

/// A user deleted a passkey.
#[derive(Debug, Clone)]
pub struct PasskeyDeleted<U> {
    /// The passkey's owner.
    pub user: U,
    /// The deleted passkey.
    pub passkey: Passkey,
}
