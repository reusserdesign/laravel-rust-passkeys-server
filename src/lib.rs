//! Passwordless authentication with [WebAuthn](https://www.w3.org/TR/webauthn-3/) passkeys for
//! [Laravel for Rust](https://github.com/laravel/rust-framework), after
//! [laravel/passkeys](https://github.com/laravel/passkeys-server).
//!
//! [`Passkeys`] serves the routes that the [`@laravel/passkeys`](https://github.com/laravel/passkeys)
//! client calls: registering a passkey, logging in with one, and confirming the user's password
//! with one.
//!
//! ```ignore
//! // src/app.rs
//! Application::configure().with_providers(|providers| {
//!     providers.add(laravel_passkeys::Passkeys::<User>::new().redirect("/dashboard"));
//! })
//! ```
//!
//! ```js
//! import { Passkeys } from '@laravel/passkeys'
//!
//! await Passkeys.register({ name: 'My MacBook' }) // a logged-in user
//! await Passkeys.verify() // a guest, to log in
//! ```

pub mod aaguids;
mod cbor;
mod config;
pub mod events;
pub mod handlers;
mod model;
mod passkeys;
mod user_id;
pub mod webauthn;

pub use config::PasskeysConfig;
pub use model::{Passkey, PasskeyUser};
pub use passkeys::{Action, Passkeys};
pub use user_id::{UserId, UserKey};

/// A boxed future that is `Send`, as callbacks return.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
