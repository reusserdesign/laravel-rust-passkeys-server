//! The Passkeys builder, which is also the package's service provider, and the ceremonies' actions.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::http::{Request, Response};
use laravel::model::{create, update};
use laravel::rate_limit::Limit;
use laravel::routing::{Route, Router};
use laravel::validation::InvalidInput;

use crate::events::{PasskeyDeleted, PasskeyRegistered, PasskeyVerified};
use crate::user_id::{UserKey, use_text_user_ids};
use crate::webauthn::{self, CreationOptions, PublicKeyCredential, RequestOptions};
use crate::{BoxFuture, Passkey, PasskeyUser, PasskeysConfig, handlers};

laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");
laravel::db::migrations!(pub(crate) fn text_user_id_migrations = "database/text_user_ids");

pub(crate) type AuthorizeLogin<U> =
    Arc<dyn for<'a> Fn(&'a Request, &'a U, &'a Passkey) -> BoxFuture<'a, laravel::Result<bool>> + Send + Sync>;

/// Answers a successful action instead of the package's response. See [`Passkeys::respond`].
pub(crate) type Responder = Arc<dyn Fn(&Request, Option<&Passkey>) -> laravel::Result<Response> + Send + Sync>;

/// The successful actions whose responses an application may replace with [`Passkeys::respond`],
/// as binding one of laravel/passkeys' response contracts does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// A login with a passkey. The package sends `{"redirect": ..}`, or redirects to the page the
    /// user wanted, or else the redirect.
    Login,
    /// A password confirmed with a passkey. The package sends `{"redirect": ..}`, or redirects to
    /// the page the user wanted.
    Confirmation,
    /// A new passkey. The package sends its `id` and `name`, or redirects back with the status
    /// `passkey-registered`.
    Registration,
    /// A deleted passkey. The package sends the status `passkey-deleted`, or redirects back with
    /// it.
    Deletion,
}

/// Passwordless authentication with passkeys for users of type `U`: the routes that the
/// [`@laravel/passkeys`](https://github.com/laravel/passkeys) client calls to register passkeys,
/// log in with them, and confirm the user's password with them.
///
/// `Passkeys` is the package's service provider:
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(laravel_passkeys::Passkeys::<User>::new().redirect("/dashboard"));
/// })
/// ```
pub struct Passkeys<U: PasskeyUser> {
    pub(crate) redirect: String,
    pub(crate) throttle: Option<Limit>,
    pub(crate) registers_routes: bool,
    pub(crate) registers_migrations: bool,
    pub(crate) authorize_login: Option<AuthorizeLogin<U>>,
    pub(crate) responses: HashMap<Action, Responder>,
}

impl<U: PasskeyUser> Clone for Passkeys<U> {
    fn clone(&self) -> Self {
        Self {
            redirect: self.redirect.clone(),
            throttle: self.throttle,
            registers_routes: self.registers_routes,
            registers_migrations: self.registers_migrations,
            authorize_login: self.authorize_login.clone(),
            responses: self.responses.clone(),
        }
    }
}

impl<U: PasskeyUser> fmt::Debug for Passkeys<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkeys")
            .field("user", &std::any::type_name::<U>())
            .field("redirect", &self.redirect)
            .field("throttle", &self.throttle)
            .field("registers_routes", &self.registers_routes)
            .finish_non_exhaustive()
    }
}

impl<U: PasskeyUser> Default for Passkeys<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: PasskeyUser> Passkeys<U> {
    /// The package with laravel/passkeys' defaults: 6 requests a minute on each route, and `/`
    /// after logging in.
    #[must_use]
    pub fn new() -> Self {
        Self {
            redirect: "/".to_owned(),
            throttle: Some(Limit::per_minute(6)),
            registers_routes: true,
            registers_migrations: true,
            authorize_login: None,
            responses: HashMap::new(),
        }
    }

    /// Where users go after logging in with a passkey, unless they were on their way to another
    /// page.
    #[must_use]
    pub fn redirect(mut self, path: impl Into<String>) -> Self {
        self.redirect = path.into();
        self
    }

    /// How many requests each route takes from one client, or `None` for no limit.
    #[must_use]
    pub fn throttle(mut self, limit: Option<Limit>) -> Self {
        self.throttle = limit;
        self
    }

    /// Don't register the routes, so the application can register them itself with
    /// [`routes`](Self::routes) or the [`handlers`].
    #[must_use]
    pub fn ignore_routes(mut self) -> Self {
        self.registers_routes = false;
        self
    }

    /// Don't register the migrations that create the `passkeys` table and, for users keyed by text,
    /// change its `user_id` column to text.
    #[must_use]
    pub fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }

    /// Decide whether a user who proved a passkey may log in, as `Passkeys::authorizeLoginUsing`
    /// does, such as to refuse suspended accounts. Return `false`, or a validation error of your
    /// own, to refuse.
    #[must_use]
    pub fn authorize_login_using<F>(mut self, authorize: F) -> Self
    where
        F: for<'a> Fn(&'a Request, &'a U, &'a Passkey) -> BoxFuture<'a, laravel::Result<bool>> + Send + Sync + 'static,
    {
        self.authorize_login = Some(Arc::new(authorize));
        self
    }

    /// Answer `action` with `respond` instead of the package's response. `respond` gets the
    /// passkey of a registration.
    #[must_use]
    pub fn respond(
        mut self,
        action: Action,
        respond: impl Fn(&Request, Option<&Passkey>) -> laravel::Result<Response> + Send + Sync + 'static,
    ) -> Self {
        self.responses.insert(action, Arc::new(respond));
        self
    }

    /// Registers the routes on `route`, at laravel/passkeys' paths. The provider calls it on the
    /// `web` group, unless [`ignore_routes`](Self::ignore_routes) is set.
    pub fn routes(&self, route: &mut Router) {
        let throttled = |route: &mut Route| {
            if let Some(limit) = self.throttle {
                route.middleware(Throttle::new(limit));
            }
        };

        throttled(
            route
                .get("/passkeys/login/options", handlers::login_options::<U>)
                .middleware(RedirectIfAuthenticated),
        );
        throttled(
            route
                .post("/passkeys/login", handlers::login::<U>)
                .middleware(RedirectIfAuthenticated),
        );
        throttled(
            route
                .get("/passkeys/confirm/options", handlers::confirmation_options::<U>)
                .middleware(Authenticate),
        );
        throttled(
            route
                .post("/passkeys/confirm", handlers::confirm::<U>)
                .middleware(Authenticate),
        );
        throttled(
            route
                .get("/user/passkeys/options", handlers::registration_options::<U>)
                .middleware(Authenticate),
        );
        throttled(
            route
                .post("/user/passkeys", handlers::store::<U>)
                .middleware(Authenticate),
        );
        route
            .delete("/user/passkeys/{passkey}", handlers::destroy::<U>)
            .middleware(Authenticate);
    }

    /// The user's passkeys, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn passkeys_of(&self, user: &U) -> laravel::Result<Vec<Passkey>> {
        Passkey::query()
            .filter(Passkey::user_id.eq(user.passkey_user_id()))
            .oldest(Passkey::id)
            .get()
            .await
    }

    /// Whether the user has a passkey.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn has_passkeys(&self, user: &U) -> laravel::Result<bool> {
        Passkey::query()
            .filter(Passkey::user_id.eq(user.passkey_user_id()))
            .exists()
            .await
    }

    /// The options of a ceremony that registers a passkey for `user`, as
    /// `GenerateRegistrationOptions` makes them: a discoverable credential with user verification,
    /// excluding the user's passkeys.
    ///
    /// # Errors
    ///
    /// Fails when the settings are missing, or the query fails.
    pub async fn registration_options(&self, user: &U) -> laravel::Result<CreationOptions> {
        let config = laravel::config();
        let config = config.section::<PasskeysConfig>();
        let exclude = self
            .passkeys_of(user)
            .await?
            .into_iter()
            .map(|passkey| passkey.credential_id)
            .collect();

        CreationOptions::new(
            &config.relying_party()?,
            &user.passkey_user_handle(&config.user_handle_secret()?),
            user.passkey_username(),
            user.passkey_display_name(),
            exclude,
        )
        .map_err(|error| laravel::abort_with(500, error.to_string()))
    }

    /// The options of a ceremony that verifies a passkey, as `GenerateVerificationOptions` makes
    /// them: any of the user's passkeys for a logged-in `user`, or any discoverable one.
    ///
    /// # Errors
    ///
    /// Fails when the settings are missing, or the query fails.
    pub async fn verification_options(&self, user: Option<&U>) -> laravel::Result<RequestOptions> {
        let allow = match user {
            Some(user) => self
                .passkeys_of(user)
                .await?
                .into_iter()
                .map(|passkey| passkey.credential_id)
                .collect(),
            None => Vec::new(),
        };
        let config = laravel::config();

        RequestOptions::new(&config.section::<PasskeysConfig>().relying_party()?, allow)
            .map_err(|error| laravel::abort_with(500, error.to_string()))
    }

    /// Checks a registration's `credential` against its `options`, and stores the new passkey for
    /// `user` with `name`, as `StorePasskey` does. Dispatches [`PasskeyRegistered`].
    ///
    /// # Errors
    ///
    /// Fails with a validation error on `credential` when the ceremony fails or the passkey is
    /// registered already.
    pub async fn store(
        &self,
        user: &U,
        name: &str,
        credential: &PublicKeyCredential,
        options: &CreationOptions,
    ) -> laravel::Result<Passkey> {
        let config = laravel::config();
        let passkeys_config = config.section::<PasskeysConfig>();
        let rp = passkeys_config.relying_party()?;
        let handle = webauthn::base64url(&user.passkey_user_handle(&passkeys_config.user_handle_secret()?));
        if options.user_id != handle {
            return Err(invalid("Unable to register passkey. Please try again."));
        }
        spend(&options.challenge, options.timeout, "registration").await?;
        let (credential_id, stored) = webauthn::verify_registration(credential, options, &rp).map_err(|error| {
            tracing::debug!(%error, "passkey registration refused");
            invalid("Unable to register passkey. Please try again.")
        })?;
        if Passkey::first_where(Passkey::credential_id.eq(&credential_id))
            .await?
            .is_some()
        {
            return Err(invalid("Unable to register this passkey."));
        }

        let passkey = create!(Passkey {
            user_id: user.passkey_user_id(),
            name: name.to_owned(),
            credential_id,
            credential: stored,
        })
        .await?;

        laravel::event::dispatch(PasskeyRegistered {
            user: user.clone(),
            passkey: passkey.clone(),
        })
        .await?;

        Ok(passkey)
    }

    /// Checks an authentication's `credential` against its `options` and the stored passkey, and
    /// records its use, as `VerifyPasskey` does. With a `user`, the passkey must be theirs.
    /// Dispatches [`PasskeyVerified`].
    ///
    /// # Errors
    ///
    /// Fails with a validation error on `credential` when the passkey isn't known, isn't the
    /// user's, or the ceremony fails.
    pub async fn verify(
        &self,
        credential: &PublicKeyCredential,
        options: &RequestOptions,
        user: Option<&U>,
    ) -> laravel::Result<(U, Passkey)> {
        const UNKNOWN: &str = "Passkey not recognized. It may have been removed from your account.";
        let credential_id = webauthn::base64url(&credential.raw_id);
        let Some(mut passkey) = Passkey::first_where(Passkey::credential_id.eq(&credential_id)).await? else {
            return Err(invalid(UNKNOWN));
        };
        if user.is_some_and(|user| user.passkey_user_id() != passkey.user_id) {
            return Err(invalid(UNKNOWN));
        }

        spend(&options.challenge, options.timeout, "verification").await?;
        let config = laravel::config();
        let rp = config.section::<PasskeysConfig>().relying_party()?;
        let stored = webauthn::verify_assertion(credential, options, &passkey.credential, &rp).map_err(|error| {
            tracing::debug!(%error, "passkey verification refused");
            invalid("Unable to verify passkey. Please try again.")
        })?;

        let Some(key) = passkey.user_id.key::<U::Key>() else {
            return Err(invalid(UNKNOWN));
        };
        let Some(owner) = laravel::model::__query::<U>().find(key).await? else {
            return Err(invalid(UNKNOWN));
        };
        update!(passkey {
            credential: stored,
            last_used_at: Some(laravel::now().timestamp()),
        })
        .await?;

        laravel::event::dispatch(PasskeyVerified {
            user: owner.clone(),
            passkey: passkey.clone(),
        })
        .await?;

        Ok((owner, passkey))
    }

    /// Deletes the user's `passkey`, as `DeletePasskey` does. Dispatches [`PasskeyDeleted`].
    ///
    /// # Errors
    ///
    /// Fails when the delete fails.
    pub async fn delete(&self, user: &U, passkey: Passkey) -> laravel::Result<()> {
        passkey.clone().delete().await?;

        laravel::event::dispatch(PasskeyDeleted {
            user: user.clone(),
            passkey,
        })
        .await
    }

    pub(crate) async fn allows_login(&self, request: &Request, user: &U, passkey: &Passkey) -> laravel::Result<bool> {
        match &self.authorize_login {
            Some(authorize) => authorize(request, user, passkey).await,
            None => Ok(true),
        }
    }
}

/// Marks a ceremony's challenge as answered, atomically in the default cache store, so the same
/// options can't be answered twice: not by a replayed request, nor by two requests at once, nor
/// with sessions that live in the client's cookie.
async fn spend(challenge: &str, timeout: u64, kind: &str) -> laravel::Result<()> {
    let lifetime = std::time::Duration::from_millis(timeout).saturating_add(std::time::Duration::from_secs(120));
    if !laravel::cache::add(&format!("passkeys.challenge.{challenge}"), true, lifetime).await? {
        return Err(invalid(&format!("Passkey {kind} session expired. Please try again.")));
    }
    Ok(())
}

/// A validation error on the `credential` field, as `InvalidPasskeyException` makes one.
pub(crate) fn invalid(message: &str) -> laravel::Error {
    let mut errors = InvalidInput::new();
    errors.add("credential", message);
    errors.into()
}

impl<U: PasskeyUser> ServiceProvider for Passkeys<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(PasskeysConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.clone());

        let text = <U::Key as UserKey>::TEXT;
        use_text_user_ids(text);
        if self.registers_migrations {
            app.migrations().add(migrations());
            if text {
                app.migrations().add(text_user_id_migrations());
            }
        }
        if self.registers_routes {
            let passkeys = self.clone();
            app.routing().web(move |route| passkeys.routes(route));
        }
    }

    async fn boot(&self, _app: &Container) -> laravel::Result<()> {
        laravel::config()
            .section::<PasskeysConfig>()
            .relying_party()
            .map(|_| ())
    }
}
