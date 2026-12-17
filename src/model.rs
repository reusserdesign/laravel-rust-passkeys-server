//! The `passkeys` table, and what Laravel needs of the users who own passkeys.

use hmac::{Hmac, Mac};
use laravel::auth::Authenticatable;
use laravel::db::Value;
use laravel::model::{Model, model};
use laravel::time::Timestamp;
use sha2::Sha256;

use crate::aaguids;
use crate::user_id::{UserId, UserKey};
use crate::webauthn::StoredCredential;

/// A passkey: a public key on one of the user's authenticators, such as iCloud Keychain or a
/// security key.
#[model]
pub struct Passkey {
    pub id: i64,
    /// The owner's ID: an integer, or text for users keyed by UUIDs, ULIDs, or strings.
    pub user_id: UserId,
    /// The name the user gave the passkey, such as "My MacBook".
    pub name: String,
    /// The credential ID, base64url.
    pub credential_id: String,
    /// The public key and what the authenticator said about it.
    #[serde(skip)]
    pub credential: StoredCredential,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Passkey {
    /// The name of the authenticator that holds the passkey, such as "iCloud Keychain", or `None`
    /// when it didn't say.
    #[must_use]
    pub fn authenticator(&self) -> Option<&'static str> {
        if self.credential.aaguid == aaguids::UNKNOWN {
            return None;
        }
        aaguids::label_for(&self.credential.aaguid)
    }
}

/// A user who may have passkeys: a model that derives `Authenticatable`, whose `auth_id` is its
/// key. The application's `User` model is one, keyed by an integer, a [`Uuid`](laravel::str::Uuid),
/// a [`Ulid`](laravel::str::Ulid), or a `String`. See [`UserKey`].
///
/// Authenticators show the user's `name` column, or else `email`, and their `email` as the
/// username, as laravel/passkeys does.
pub trait PasskeyUser: Authenticatable<Id = <Self as Model>::Key> + Model<Key: UserKey> {
    /// The ID that the user's passkeys hold in `user_id`.
    fn passkey_user_id(&self) -> UserId {
        UserId::of(&self.auth_id())
    }

    /// The opaque, stable user handle that the user's passkeys hold: an HMAC of the table and key,
    /// so it reveals neither.
    fn passkey_user_handle(&self, secret: &str) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
        mac.update(format!("{}|{}", Self::META.table, self.auth_id()).as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// The name authenticators show for the user.
    fn passkey_display_name(&self) -> String {
        column(self, "name")
            .or_else(|| column(self, "email"))
            .unwrap_or_else(|| self.auth_id().to_string())
    }

    /// The username authenticators show for the user.
    fn passkey_username(&self) -> String {
        column(self, "email").unwrap_or_else(|| self.auth_id().to_string())
    }
}

impl<U> PasskeyUser for U where U: Authenticatable<Id = <U as Model>::Key> + Model<Key: UserKey> {}

fn column<U: Model>(user: &U, name: &str) -> Option<String> {
    let column = U::META.columns.iter().find(|column| column.name == name)?;
    match (column.value)(user) {
        Value::Text(Some(text)) if !text.is_empty() => Some(text.into_owned()),
        _ => None,
    }
}
