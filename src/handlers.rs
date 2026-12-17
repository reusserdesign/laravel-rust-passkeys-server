//! The handlers of the passkey routes, one per controller action of laravel/passkeys.
//!
//! They're generic over the user type, so an application that registers the routes itself, as
//! Fortify does, routes `laravel_passkeys::handlers::login::<User>`.

use laravel::auth::{Auth, Authenticated};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::routing::Params;
use laravel::validation::InvalidInput;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::passkeys::{Action, invalid};
use crate::webauthn::{CreationOptions, PublicKeyCredential, RequestOptions};
use crate::{Passkey, PasskeyUser, Passkeys};

/// The session keys of a ceremony's options, between its two requests.
const REGISTRATION_OPTIONS: &str = "passkey.registration_options";
const VERIFICATION_OPTIONS: &str = "passkey.verification_options";
/// The session key of when the user last confirmed their password, as Laravel names it.
const PASSWORD_CONFIRMED_AT: &str = "auth.password_confirmed_at";
/// The session key of the page a guest tried to visit before logging in.
const INTENDED: &str = "url.intended";

/// Starts a ceremony: keeps its options in the session, and sends them as `{"options": ..}`.
fn start<T: Serialize>(request: &Request, options: &T, json: Value) -> laravel::Result<Json<Value>> {
    request.session()?.put(
        if json.get("rp").is_some() {
            REGISTRATION_OPTIONS
        } else {
            VERIFICATION_OPTIONS
        },
        options,
    );

    Ok(Json(json!({ "options": json })))
}

/// Takes a ceremony's options from the session, so each can be answered once.
fn finish<T: DeserializeOwned>(request: &Request, key: &str, kind: &str) -> laravel::Result<T> {
    request
        .session()?
        .pull::<T>(key)
        .ok_or_else(|| invalid(&format!("Passkey {kind} session expired. Please try again.")))
}

/// The request's input, and its `credential`, checked as laravel/passkeys' form requests check it.
fn credential(request: &Request) -> laravel::Result<(Map<String, Value>, PublicKeyCredential)> {
    let input = request.parse::<Map<String, Value>>()?;
    let Some(credential) = input.get("credential").filter(|credential| !credential.is_null()) else {
        return Err(invalid("The credential field is required."));
    };
    let credential = PublicKeyCredential::from_json(credential).map_err(|_| invalid("Invalid credential format."))?;

    Ok((input, credential))
}

fn boolean(input: &Map<String, Value>, field: &str) -> bool {
    match input.get(field) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_i64() == Some(1),
        Some(Value::String(text)) => matches!(text.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
        _ => false,
    }
}

/// The page the user wanted before they had to log in or confirm their password, or else
/// `fallback`.
fn intended(request: &Request, fallback: &str) -> String {
    let to = request
        .session()
        .ok()
        .and_then(|session| session.pull::<String>(INTENDED))
        .unwrap_or_else(|| fallback.to_owned());
    if to.starts_with('/') { laravel::url::to(&to) } else { to }
}

fn respond<U: PasskeyUser>(
    passkeys: &Passkeys<U>,
    action: Action,
    request: &Request,
    passkey: Option<&Passkey>,
    default: impl FnOnce() -> laravel::Result<Response>,
) -> laravel::Result<Response> {
    match passkeys.responses.get(&action) {
        Some(respond) => respond(request, passkey),
        None => default(),
    }
}

/// `GET /passkeys/login/options`: the options of a login with any discoverable passkey.
pub async fn login_options<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let options = passkeys.verification_options(None).await?;
    start(&request, &options, options.to_json())
}

/// `POST /passkeys/login`: logs in the user whose passkey answered the login options.
pub async fn login<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Response> {
    let (input, credential) = credential(&request)?;
    let options: RequestOptions = finish(&request, VERIFICATION_OPTIONS, "verification")?;
    let (user, passkey) = passkeys.verify(&credential, &options, None).await?;

    if !passkeys.allows_login(&request, &user, &passkey).await? {
        return Err(invalid("Unable to sign in with this account."));
    }
    auth.login(&user).remember(boolean(&input, "remember")).await?;

    respond(&passkeys, Action::Login, &request, Some(&passkey), || {
        let to = intended(&request, &passkeys.redirect);
        if request.wants_json() {
            return Ok(Json(json!({ "redirect": to })).into_response());
        }
        Ok(Redirect::to(to).into_response())
    })
}

/// `GET /passkeys/confirm/options`: the options of a confirmation with one of the user's
/// passkeys.
pub async fn confirmation_options<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let options = passkeys.verification_options(Some(&user)).await?;
    start(&request, &options, options.to_json())
}

/// `POST /passkeys/confirm`: confirms the user's password with one of their passkeys, so routes
/// that ask for a recent password confirmation let them through.
pub async fn confirm<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let (_, credential) = credential(&request)?;
    let options: RequestOptions = finish(&request, VERIFICATION_OPTIONS, "verification")?;
    let (_, passkey) = passkeys.verify(&credential, &options, Some(&user)).await?;
    request
        .session()?
        .put(PASSWORD_CONFIRMED_AT, laravel::now().timestamp().as_second());

    respond(&passkeys, Action::Confirmation, &request, Some(&passkey), || {
        let to = intended(&request, "/");
        if request.wants_json() {
            return Ok(Json(json!({ "redirect": to })).into_response());
        }
        Ok(Redirect::to(to).into_response())
    })
}

/// `GET /user/passkeys/options`: the options of a ceremony that registers a new passkey.
pub async fn registration_options<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let options = passkeys.registration_options(&user).await?;
    start(&request, &options, options.to_json())
}

/// `POST /user/passkeys`: stores the passkey that answered the registration options, with the
/// `name` the user gave it.
pub async fn store<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let input = request.parse::<Map<String, Value>>()?;
    let name = input
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let mut errors = InvalidInput::new();
    if name.is_empty() {
        errors.add("name", "The name field is required.");
    } else if name.chars().count() > 255 {
        errors.add("name", "The name field must not be greater than 255 characters.");
    }
    if !errors.is_empty() {
        return Err(errors.into());
    }
    let (_, credential) = credential(&request)?;
    let options: CreationOptions = finish(&request, REGISTRATION_OPTIONS, "registration")?;

    let passkey = passkeys.store(&user, name, &credential, &options).await?;

    respond(&passkeys, Action::Registration, &request, Some(&passkey), || {
        if !request.wants_json() {
            return Ok(Redirect::back().with("status", "passkey-registered").into_response());
        }
        Ok(Json(json!({
            "status": "passkey-registered",
            "id": passkey.id.to_string(),
            "name": passkey.name,
        }))
        .into_response())
    })
}

/// `DELETE /user/passkeys/{passkey}`: deletes one of the user's passkeys. Another user's passkey
/// gets a `403`.
pub async fn destroy<U: PasskeyUser>(
    passkeys: Inject<Passkeys<U>>,
    Authenticated(user): Authenticated<U>,
    Params(id): Params<i64>,
    request: Request,
) -> laravel::Result<Response> {
    let passkey = Passkey::find_or_fail(id).await?;
    if passkey.user_id != user.passkey_user_id() {
        return Err(laravel::abort_with(403, "This action is unauthorized."));
    }
    passkeys.delete(&user, passkey.clone()).await?;

    respond(&passkeys, Action::Deletion, &request, Some(&passkey), || {
        if request.wants_json() {
            return Ok(Json(json!({ "status": "passkey-deleted" })).into_response());
        }
        Ok(Redirect::back().with("status", "passkey-deleted").into_response())
    })
}
