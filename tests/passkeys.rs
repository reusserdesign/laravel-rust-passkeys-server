mod common;

use laravel::testing::prelude::*;
use laravel_passkeys::events::{PasskeyDeleted, PasskeyRegistered, PasskeyVerified};
use laravel_passkeys::{Passkey, Passkeys, UserId};

use common::{Authenticator, User};

#[laravel::test(app = common::create)]
async fn users_can_register_a_passkey(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user("taylor@laravel.com").await?;

    let options = app.get("/user/passkeys/options").acting_as(&user).await;
    let json = options.assert_ok().json();
    let options_json = &json["options"];
    assert_eq!(options_json["rp"]["id"], "acme.test");
    assert_eq!(options_json["user"]["name"], "taylor@laravel.com");
    assert_eq!(options_json["user"]["displayName"], "Taylor");
    assert_eq!(options_json["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(options_json["attestation"], "none");

    let mut authenticator = Authenticator::new();
    let credential = authenticator.register(options_json);
    app.post("/user/passkeys")
        .acting_as(&user)
        .with_cookies_from(&options)
        .json(json!({ "name": "My MacBook", "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "status": "passkey-registered", "name": "My MacBook" }));

    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id))
        .await?
        .expect("the passkey exists");
    assert_eq!(passkey.credential_id, authenticator.id());
    assert_eq!(passkey.authenticator(), Some("Apple Passwords"));
    assert!(passkey.credential.backup_eligible);
    assert_eq!(passkey.credential.transports, ["internal", "hybrid"]);
    assert_eq!(events.dispatched::<PasskeyRegistered<User>>().len(), 1);

    // The options are spent...
    app.post("/user/passkeys")
        .acting_as(&user)
        .with_cookies_from(&options)
        .json(json!({ "name": "Again", "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Passkey registration session expired.")]);

    // The next options exclude the passkey...
    let next = app.get("/user/passkeys/options").acting_as(&user).await.json();
    assert_eq!(next["options"]["excludeCredentials"][0]["id"], authenticator.id());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn browser_registrations_redirect_back(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();

    let options = app.get("/user/passkeys/options").acting_as(&user).await;
    let credential = authenticator.register(&options.json()["options"]);
    app.post("/user/passkeys")
        .acting_as(&user)
        .with_cookies_from(&options)
        .from("/settings")
        .form([
            ("name", "My MacBook".to_owned()),
            ("credential", credential.to_string()),
        ])
        .await
        .assert_invalid(&["credential"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn registrations_from_another_origin_are_refused(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    authenticator.origin = "https://evil.test".to_owned();

    common::register(&app, &user, &mut authenticator, "Phished")
        .await
        .assert_invalid_messages(&[("credential", "Unable to register passkey. Please try again.")]);
    assert!(Passkey::first_where(Passkey::user_id.eq(user.id)).await?.is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn registrations_need_a_name_and_credential(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;

    app.post("/user/passkeys")
        .acting_as(&user)
        .json(json!({}))
        .await
        .assert_invalid(&["name"]);
    app.post("/user/passkeys")
        .acting_as(&user)
        .json(json!({ "name": "Key", "credential": { "id": "AQI" } }))
        .await
        .assert_invalid_messages(&[("credential", "Invalid credential format.")]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_log_in_with_a_passkey(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    common::register(&app, &user, &mut authenticator, "My MacBook")
        .await
        .assert_ok();

    let options = app.get("/passkeys/login/options").await;
    let json = options.assert_ok().json();
    assert_eq!(json["options"]["rpId"], "acme.test");
    assert_eq!(json["options"]["userVerification"], "required");
    assert!(
        json["options"].get("allowCredentials").is_none(),
        "any discoverable passkey"
    );

    let credential = authenticator.sign(&json["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential, "remember": true }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "https://acme.test/dashboard" }))
        .assert_authenticated_as(&user);

    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id)).await?.unwrap();
    assert_eq!(passkey.credential.counter, 1);
    assert!(passkey.last_used_at.is_some());
    assert_eq!(events.dispatched::<PasskeyVerified<User>>().len(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn replayed_and_cloned_logins_are_refused(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    common::register(&app, &user, &mut authenticator, "My MacBook")
        .await
        .assert_ok();

    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok();

    // The same response again: the options are spent...
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Passkey verification session expired.")])
        .assert_guest();

    // A clone whose counter didn't go up...
    authenticator.counter = 0;
    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Unable to verify passkey.")])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn forged_signatures_and_unknown_passkeys_are_refused(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    common::register(&app, &user, &mut authenticator, "My MacBook")
        .await
        .assert_ok();

    // Another key claiming the same credential ID...
    let mut forger = Authenticator::new();
    forger.credential_id = authenticator.credential_id.clone();
    forger.user_handle = authenticator.user_handle.clone();
    let options = app.get("/passkeys/login/options").await;
    let credential = forger.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid(&["credential"])
        .assert_guest();

    let mut stranger = Authenticator::new();
    let options = app.get("/passkeys/login/options").await;
    let credential = stranger.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Passkey not recognized.")]);

    Ok(())
}

fn refusing() -> Application {
    common::configure_with(|| {
        Passkeys::new().authorize_login_using(|_request, user: &User, _passkey| {
            let allowed = user.email != "banned@laravel.com";
            Box::pin(async move { Ok(allowed) })
        })
    })
    .create()
}

#[laravel::test(app = refusing)]
async fn applications_can_refuse_logins(app: Application) -> laravel::Result<()> {
    let user = common::user("banned@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    common::register(&app, &user, &mut authenticator, "Key")
        .await
        .assert_ok();

    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Unable to sign in with this account.")])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_confirm_their_password_with_their_own_passkey(app: Application) -> laravel::Result<()> {
    let taylor = common::user("taylor@laravel.com").await?;
    let abigail = common::user("abigail@laravel.com").await?;
    let mut taylors = Authenticator::new();
    let mut abigails = Authenticator::new();
    common::register(&app, &taylor, &mut taylors, "Taylor's")
        .await
        .assert_ok();
    common::register(&app, &abigail, &mut abigails, "Abigail's")
        .await
        .assert_ok();

    let options = app.get("/passkeys/confirm/options").acting_as(&taylor).await;
    let json = options.json();
    assert_eq!(json["options"]["allowCredentials"][0]["id"], taylors.id());

    let credential = abigails.sign(&json["options"]);
    app.post("/passkeys/confirm")
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid(&["credential"])
        .assert_session_missing("auth.password_confirmed_at");

    let options = app.get("/passkeys/confirm/options").acting_as(&taylor).await;
    let credential = taylors.sign(&options.json()["options"]);
    app.post("/passkeys/confirm")
        .acting_as(&taylor)
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "https://acme.test" }))
        .assert_session_present("auth.password_confirmed_at");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_can_delete_only_their_own_passkeys(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake();
    let taylor = common::user("taylor@laravel.com").await?;
    let abigail = common::user("abigail@laravel.com").await?;
    common::register(&app, &taylor, &mut Authenticator::new(), "Key")
        .await
        .assert_ok();
    let passkey = Passkey::first_where(Passkey::user_id.eq(taylor.id)).await?.unwrap();
    let path = format!("/user/passkeys/{}", passkey.id);

    app.delete(&path).acting_as(&abigail).await.assert_forbidden();
    app.delete("/user/passkeys/999999")
        .acting_as(&taylor)
        .await
        .assert_not_found();

    app.delete(&path)
        .acting_as(&taylor)
        .header("accept", "application/json")
        .await
        .assert_ok()
        .assert_json(json!({ "status": "passkey-deleted" }));
    assert!(Passkey::first_where(Passkey::user_id.eq(taylor.id)).await?.is_none());
    assert_eq!(events.dispatched::<PasskeyDeleted<User>>().len(), 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn guests_and_users_get_the_routes_meant_for_them(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;

    app.get("/user/passkeys/options")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();
    app.get("/passkeys/login/options")
        .acting_as(&user)
        .await
        .assert_redirect();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn options_expire_and_their_challenge_works_once(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    let mut authenticator = Authenticator::new();
    common::register(&app, &user, &mut authenticator, "My MacBook")
        .await
        .assert_ok();

    // Options answered after their timeout...
    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.travel(5.minutes());
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_invalid_messages(&[("credential", "Unable to verify passkey.")])
        .assert_guest();

    // The same answer sent again with options a cookie session would still hold...
    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.sign(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok();
    let passkeys = laravel_passkeys::Passkeys::<User>::new();
    let options: laravel_passkeys::webauthn::RequestOptions = serde_json::from_value(serde_json::json!({
        "challenge": options.json()["options"]["challenge"],
        "rp_id": "acme.test",
        "allow_credentials": [],
        "timeout": 60000,
        "expires_at": laravel::now().timestamp().as_second() + 60,
    }))
    .unwrap();
    let credential = laravel_passkeys::webauthn::PublicKeyCredential::from_json(&credential).unwrap();
    let error = passkeys
        .verify(&credential, &options, None)
        .await
        .expect_err("the challenge is spent");
    assert!(format!("{error:?}").contains("session expired"), "{error:?}");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_keyed_by_integers_keep_a_big_integer_user_id(app: Application) -> laravel::Result<()> {
    let user = common::user("taylor@laravel.com").await?;
    common::register(&app, &user, &mut Authenticator::new(), "Key")
        .await
        .assert_ok();

    let passkey = Passkey::first_where(Passkey::user_id.eq(user.id)).await?.unwrap();
    assert_eq!(passkey.user_id, UserId::Integer(user.id));
    assert_eq!(passkey.user_id.key::<i64>(), Some(user.id));
    let kind: Option<String> = laravel::db::query!("select typeof(user_id) from passkeys")
        .select_one_as()
        .await?;
    assert_eq!(kind.as_deref(), Some("integer"));

    // The foreign key still deletes a user's passkeys with them...
    user.delete().await?;
    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}
