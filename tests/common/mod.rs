#![allow(dead_code)]

use laravel::auth::{Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_passkeys::Passkeys;
use laravel_passkeys::webauthn::base64url;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

laravel::db::migrations!(pub fn migrations = "tests/migrations");

pub const ORIGIN: &str = "https://acme.test";
/// Apple Passwords.
pub const AAGUID: [u8; 16] = [
    0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd,
];

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

pub fn configure_with(passkeys: impl Fn() -> Passkeys<User> + 'static) -> ApplicationBuilder {
    let provider = passkeys();
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", ORIGIN),
            ("BCRYPT_ROUNDS", "4"),
            ("CACHE_STORE", "memory"),
            ("SESSION_DRIVER", "memory"),
            ("QUEUE_CONNECTION", "sync"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/dashboard", async || "dashboard").middleware(Authenticate);
            });
        })
        .refresh_database()
}

pub fn create() -> Application {
    configure_with(|| Passkeys::new().redirect("/dashboard")).create()
}

pub async fn user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Taylor",
        email,
        password: "password",
    })
    .await
}

/// A software authenticator: a P-256 key that registers passkeys and signs logins as a platform
/// authenticator does.
pub struct Authenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    pub counter: u32,
    pub user_handle: Vec<u8>,
    pub origin: String,
}

impl Default for Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl Authenticator {
    pub fn new() -> Self {
        let mut credential_id = vec![0; 16];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut credential_id);

        Self {
            key: SigningKey::random(&mut OsRng),
            credential_id,
            counter: 0,
            user_handle: Vec::new(),
            origin: ORIGIN.to_owned(),
        }
    }

    pub fn id(&self) -> String {
        base64url(&self.credential_id)
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn rp_id_hash(rp_id: &str) -> Vec<u8> {
        Sha256::digest(rp_id.as_bytes()).to_vec()
    }

    /// Answers `navigator.credentials.create` with `options`, as `toJSON` encodes the result.
    pub fn register(&mut self, options: &Value) -> Value {
        self.user_handle = laravel_passkeys::webauthn::from_base64url(options["user"]["id"].as_str().unwrap()).unwrap();
        let client_data = self.client_data("webauthn.create", options);

        let point = self.key.verifying_key().to_encoded_point(false);
        let cose = map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), bytes(point.x().unwrap())),
            (int(-3), bytes(point.y().unwrap())),
        ]);
        let mut auth_data = Self::rp_id_hash(options["rp"]["id"].as_str().unwrap());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10 | 0x40);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&AAGUID);
        auth_data.extend_from_slice(&u16::try_from(self.credential_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose);

        let attestation = map(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), map(Vec::new())),
            (text("authData"), bytes(&auth_data)),
        ]);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url(&client_data),
                "attestationObject": base64url(&attestation),
                "transports": ["internal", "hybrid"],
            },
        })
    }

    /// Answers `navigator.credentials.get` with `options`, as `toJSON` encodes the result.
    pub fn sign(&mut self, options: &Value) -> Value {
        self.counter += 1;
        let client_data = self.client_data("webauthn.get", options);
        let mut auth_data = Self::rp_id_hash(options["rpId"].as_str().unwrap());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());

        let mut message = auth_data.clone();
        message.extend_from_slice(&Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&message);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url(&client_data),
                "authenticatorData": base64url(&auth_data),
                "signature": base64url(signature.to_der().as_bytes()),
                "userHandle": base64url(&self.user_handle),
            },
        })
    }
}

// A minimal CBOR encoder, for the authenticator...

fn head(major: u8, value: u64) -> Vec<u8> {
    match value {
        0..=23 => vec![major << 5 | u8::try_from(value).unwrap()],
        24..=0xff => vec![major << 5 | 24, u8::try_from(value).unwrap()],
        _ => {
            let mut encoded = vec![major << 5 | 25];
            encoded.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
            encoded
        }
    }
}

fn int(value: i64) -> Vec<u8> {
    if value >= 0 {
        head(0, value.unsigned_abs())
    } else {
        head(1, (-1 - value).unsigned_abs())
    }
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len() as u64), value.to_vec()].concat()
}

fn text(value: &str) -> Vec<u8> {
    [head(3, value.len() as u64), value.as_bytes().to_vec()].concat()
}

fn map(entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let mut encoded = head(5, entries.len() as u64);
    for (key, value) in entries {
        encoded.extend(key);
        encoded.extend(value);
    }
    encoded
}

/// Registers `authenticator`'s passkey for `user` through the routes.
pub async fn register(app: &Application, user: &User, authenticator: &mut Authenticator, name: &str) -> TestResponse {
    let options = app.get("/user/passkeys/options").acting_as(user).await;
    let credential = authenticator.register(&options.json()["options"]);

    app.post("/user/passkeys")
        .acting_as(user)
        .with_cookies_from(&options)
        .json(json!({ "name": name, "credential": credential }))
        .await
}

pub use laravel::testing::TestResponse;
