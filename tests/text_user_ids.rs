//! Users keyed by text: UUIDs and ULIDs. A test binary of its own, as the package reads the user's
//! key type once for the process.

mod common;

use laravel::auth::{AuthConfig, Authenticatable, RememberToken};
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::str::{Ulid, Uuid};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_passkeys::{Passkey, PasskeyUser, Passkeys, UserId};

use common::{Authenticator, ORIGIN};

laravel::db::migrations!(fn migrations = "tests/text_migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[model]
#[derive(Authenticatable)]
pub struct Guest {
    pub id: Ulid,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

fn configure<U: PasskeyUser>(guard: fn(&mut AuthConfig)) -> ApplicationBuilder {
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
        .with_auth(move |auth, _| guard(auth))
        .with_providers(|providers| {
            providers.add(Passkeys::<U>::new().redirect("/dashboard"));
        })
        .refresh_database()
}

fn uuid_app() -> Application {
    configure::<User>(|auth| {
        auth.session::<model::Users<User>>();
    })
    .create()
}

fn ulid_app() -> Application {
    configure::<Guest>(|auth| {
        auth.session::<model::Users<Guest>>();
    })
    .create()
}

/// Registers a passkey for `user`, then logs in with it as a guest.
async fn register_and_log_in<U: PasskeyUser>(app: &Application, user: &U) -> laravel::Result<Authenticator> {
    let mut authenticator = Authenticator::new();
    let options = app.get("/user/passkeys/options").acting_as(user).await;
    let credential = authenticator.register(&options.json()["options"]);
    app.post("/user/passkeys")
        .acting_as(user)
        .with_cookies_from(&options)
        .json(json!({ "name": "My MacBook", "credential": credential }))
        .await
        .assert_ok();

    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_authenticated_as(user);

    Ok(authenticator)
}

#[laravel::test(app = uuid_app)]
async fn users_keyed_by_uuids_keep_their_passkeys(app: Application) -> laravel::Result<()> {
    let user = create!(User {
        name: "Taylor",
        email: "taylor@laravel.com",
        password: "password",
    })
    .await?;
    register_and_log_in(&app, &user).await?;

    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id)).await?.unwrap();
    assert_eq!(passkey.user_id, UserId::Text(user.id.to_string()));
    assert_eq!(passkey.user_id.key::<Uuid>(), Some(user.id));
    assert_eq!(passkey.credential.counter, 1);

    let stored: Option<String> = db::query!("select user_id from passkeys").select_one_as().await?;
    assert_eq!(stored, Some(user.id.to_string()), "user_id holds the UUID as text");
    let column: Option<String> = db::query!("select type from pragma_table_info('passkeys') where name = 'user_id'")
        .select_one_as()
        .await?;
    assert_eq!(column.as_deref(), Some("varchar"));

    // Another user can't delete it...
    let other = create!(User {
        name: "Abigail",
        email: "abigail@laravel.com",
        password: "password",
    })
    .await?;
    let path = format!("/user/passkeys/{}", passkey.id);
    app.delete(&path).acting_as(&other).await.assert_forbidden();
    app.delete(&path)
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_ok();
    assert!(Passkey::first_where(Passkey::user_id.eq(user.id)).await?.is_none());

    // Without a foreign key, the application deletes a user's passkeys itself...
    register_and_log_in(&app, &other).await?;
    Passkey::query().filter(Passkey::user_id.eq(other.id)).delete().await?;
    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = ulid_app)]
async fn users_keyed_by_ulids_keep_their_passkeys_in_lowercase(app: Application) -> laravel::Result<()> {
    let guest = create!(Guest {
        email: "taylor@laravel.com",
        password: "password",
    })
    .await?;
    register_and_log_in(&app, &guest).await?;

    let passkey = Passkey::first_where(Passkey::user_id.eq(guest.id)).await?.unwrap();
    let id = guest.id.to_string();
    assert_eq!(id, id.to_lowercase());
    assert_eq!(passkey.user_id, UserId::Text(id));
    assert_eq!(passkey.user_id.key::<Ulid>(), Some(guest.id));

    Ok(())
}
