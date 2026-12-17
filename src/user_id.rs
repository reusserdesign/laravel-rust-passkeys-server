//! The IDs of the users who own passkeys: integers, or text such as UUIDs and ULIDs.

use std::borrow::Cow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};

use laravel::db::{Decode, Nullable, Row, Value};
use laravel::model::{ComparableTo, ModelKey};
use laravel::str::{Ulid, Uuid};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The ID of a passkey's owner, as the `passkeys` table's `user_id` column holds it: an integer for
/// users keyed by integers, and text for users keyed by UUIDs, ULIDs, or strings.
///
/// An integer and the text of the same number are equal, so the ID compares the same whichever way
/// the database returned it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UserId {
    /// The ID of a user keyed by an integer.
    Integer(i64),
    /// The ID of a user keyed by text, such as a UUID or a ULID.
    Text(String),
}

impl UserId {
    /// The ID of a user keyed by `key`: an integer for a key that serializes as one, and text for
    /// any other.
    #[must_use]
    pub fn of<K: UserKey>(key: &K) -> Self {
        match serde_json::to_value(key) {
            Ok(serde_json::Value::Number(number)) if number.as_i64().is_some() => {
                Self::Integer(number.as_i64().unwrap_or_default())
            }
            Ok(serde_json::Value::String(text)) => Self::Text(text),
            _ => Self::Text(key.to_string()),
        }
    }

    /// The key of the user with this ID, or `None` when the ID isn't one of `K`.
    #[must_use]
    pub fn key<K: UserKey>(&self) -> Option<K> {
        let value = match self {
            Self::Integer(id) if K::TEXT => serde_json::Value::String(id.to_string()),
            Self::Integer(id) => serde_json::Value::from(*id),
            Self::Text(text) if K::TEXT => serde_json::Value::String(text.clone()),
            Self::Text(text) => serde_json::Value::from(text.parse::<i64>().ok()?),
        };

        serde_json::from_value(value).ok()
    }

    fn text(&self) -> Cow<'_, str> {
        match self {
            Self::Integer(id) => Cow::Owned(id.to_string()),
            Self::Text(text) => Cow::Borrowed(text),
        }
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

impl PartialEq for UserId {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Integer(left), Self::Integer(right)) => left == right,
            _ => self.text() == other.text(),
        }
    }
}

impl Eq for UserId {}

impl Hash for UserId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.text().hash(state);
    }
}

impl From<i64> for UserId {
    fn from(id: i64) -> Self {
        Self::Integer(id)
    }
}

impl From<String> for UserId {
    fn from(id: String) -> Self {
        Self::Text(id)
    }
}

impl From<&str> for UserId {
    fn from(id: &str) -> Self {
        Self::Text(id.to_owned())
    }
}

impl From<Uuid> for UserId {
    fn from(id: Uuid) -> Self {
        Self::of(&id)
    }
}

impl From<Ulid> for UserId {
    fn from(id: Ulid) -> Self {
        Self::of(&id)
    }
}

impl From<UserId> for Value<'_> {
    fn from(id: UserId) -> Self {
        match id {
            UserId::Integer(id) => Value::BigInteger(Some(id)),
            UserId::Text(text) => Value::Text(Some(Cow::Owned(text))),
        }
    }
}

impl<'a> From<&'a UserId> for Value<'a> {
    fn from(id: &'a UserId) -> Self {
        match id {
            UserId::Integer(id) => Value::BigInteger(Some(*id)),
            UserId::Text(text) => Value::Text(Some(Cow::Borrowed(text))),
        }
    }
}

impl<'a> From<&&'a UserId> for Value<'a> {
    fn from(id: &&'a UserId) -> Self {
        (*id).into()
    }
}

impl Nullable for UserId {
    fn null() -> Value<'static> {
        if text_user_ids() {
            Value::Text(None)
        } else {
            Value::BigInteger(None)
        }
    }
}

impl Decode for UserId {
    fn decode(row: &Row, index: usize) -> laravel::Result<Self> {
        if !text_user_ids()
            && let Ok(id) = i64::decode(row, index)
        {
            return Ok(Self::Integer(id));
        }
        match String::decode(row, index) {
            Ok(text) => Ok(Self::Text(text)),
            Err(error) => i64::decode(row, index).map(Self::Integer).map_err(|_| error),
        }
    }
}

/// Lets `Passkey::user_id.eq(..)` take a user's key, as well as a [`UserId`].
macro_rules! comparable {
    ($($key:ty),*) => { $(
        impl ComparableTo<UserId> for $key {}
        impl ComparableTo<UserId> for &$key {}
    )* };
}

comparable!(i16, i32, i64, u16, u32, u64, String, Uuid, Ulid);

impl ComparableTo<UserId> for &str {}

/// A type that users may be keyed by, as the `passkeys` table's `user_id` column holds it.
///
/// Integers keep the column as a big integer, as Laravel's `foreignId` makes it. Text keys, such as
/// [`Uuid`], [`Ulid`], and `String`, make the package add a migration that changes the column to
/// text, as Laravel's `foreignIdFor` follows the related model's key.
///
/// Implement it for a `Newtype` key with the `TEXT` of the type it wraps.
pub trait UserKey: ModelKey + DeserializeOwned {
    /// Whether the `passkeys` table keeps the key as text.
    const TEXT: bool;
}

macro_rules! integer_keys {
    ($($key:ty),*) => { $(
        impl UserKey for $key {
            const TEXT: bool = false;
        }
    )* };
}

integer_keys!(i16, i32, i64, u16, u32, u64);

impl UserKey for Uuid {
    const TEXT: bool = true;
}

impl UserKey for Ulid {
    const TEXT: bool = true;
}

impl UserKey for String {
    const TEXT: bool = true;
}

/// Whether the registered user type is keyed by text, which the migrations and the `user_id`
/// column's decoding follow. [`Passkeys`](crate::Passkeys) sets it when it registers.
static TEXT_USER_IDS: AtomicBool = AtomicBool::new(false);

pub(crate) fn use_text_user_ids(text: bool) {
    TEXT_USER_IDS.store(text, Ordering::Relaxed);
}

pub(crate) fn text_user_ids() -> bool {
    TEXT_USER_IDS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_the_key_type() {
        let uuid = laravel::str::uuid7();
        let ulid = laravel::str::ulid();

        assert_eq!(UserId::of(&7_i64), UserId::Integer(7));
        assert_eq!(UserId::of(&7_u32), UserId::Integer(7));
        assert_eq!(UserId::of(&uuid), UserId::Text(uuid.to_string()));
        assert_eq!(UserId::of(&ulid), UserId::Text(ulid.to_string().to_lowercase()));
        assert_eq!(UserId::of(&"abc".to_owned()), UserId::Text("abc".into()));

        assert_eq!(UserId::Integer(7).key::<i64>(), Some(7));
        assert_eq!(UserId::Text("7".into()).key::<i64>(), Some(7));
        assert_eq!(UserId::Integer(7).key::<String>(), Some("7".into()));
        assert_eq!(UserId::Text(uuid.to_string()).key::<Uuid>(), Some(uuid));
        assert_eq!(UserId::Text(ulid.to_string().to_uppercase()).key::<Ulid>(), Some(ulid));
        assert_eq!(UserId::Text("abc".into()).key::<i64>(), None);
        assert_eq!(UserId::Text("abc".into()).key::<Uuid>(), None);
    }

    #[test]
    fn integers_equal_their_text() {
        assert_eq!(UserId::Integer(7), UserId::Text("7".into()));
        assert_ne!(UserId::Integer(7), UserId::Integer(8));
        assert_ne!(UserId::Text("a".into()), UserId::Text("A".into()));
        assert_eq!(UserId::Integer(7).to_string(), "7");
        assert_eq!(serde_json::to_value(UserId::Integer(7)).unwrap(), serde_json::json!(7));
        assert_eq!(serde_json::to_value(UserId::from("a")).unwrap(), serde_json::json!("a"));
    }
}
