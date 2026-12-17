# Passkeys for Laravel for Rust

Passwordless authentication with [WebAuthn](https://www.w3.org/TR/webauthn-3/) passkeys for [Laravel for Rust](https://github.com/laravel/rust-framework), after [laravel/passkeys](https://github.com/laravel/passkeys-server). It serves the routes the [`@laravel/passkeys`](https://github.com/laravel/passkeys) client calls, so users can add a passkey, log in with it, and confirm their password with it.

[Fortify for Laravel for Rust](https://github.com/reusserdesign/laravel-rust-fortify) uses it for its `passkeys` feature, as Laravel Fortify uses laravel/passkeys.

## Install

```shell
cargo add laravel-rust-passkeys
```

or in `Cargo.toml`:

```toml
[dependencies]
laravel-rust-passkeys = "0.4"
```

The crate imports as `laravel_passkeys`. It needs `laravel-rust` 0.4 with the `database` feature and Rust 1.99. The WebAuthn checks are written in Rust on [RustCrypto](https://github.com/RustCrypto)'s `p256` and `rsa`, without OpenSSL.

## Set up

Register the provider in `src/app.rs`:

```rust
Application::configure().with_providers(|providers| {
    providers.add(laravel_passkeys::Passkeys::<User>::new().redirect("/dashboard"));
})
```

The provider registers a migration that creates the `passkeys` table. Run `laravel migrate`.

`User` is a model that derives `Authenticatable`, as new applications define it. Authenticators show its `name` (or else `email`) and its `email` as the username.

### Users keyed by UUIDs or ULIDs

The `passkeys` table's `user_id` follows the user model's key, as Laravel's `foreignIdFor` does. For a key that's an integer, such as the `i64` of new applications, it's a big integer with a foreign key that deletes a user's passkeys with them. For a key that's text, such as `laravel::str::Uuid`, `laravel::str::Ulid`, or a `String`, the provider adds a migration, `2026_12_16_000000_change_passkeys_user_id_to_text`, that changes `user_id` to a string. Nothing else changes for applications keyed by integers.

A text `user_id` has no foreign key, as it can't reference PostgreSQL's native `uuid` columns, so delete a user's passkeys when you delete the user:

```rust
Passkey::query().filter(Passkey::user_id.eq(user.id)).delete().await?;
```

`Passkey::user_id` is a `UserId`: `UserId::Integer` or `UserId::Text`. Compare it with a user's key, as in `Passkey::user_id.eq(user.id)`, or get the key back with `passkey.user_id.key::<Uuid>()`. ULIDs are stored in lowercase, as laravel-rust 0.4 writes them. For a key type of your own, such as a `Newtype` over one of these, implement `UserKey` with the `TEXT` of the type it wraps.

## Routes

| Method | Path | |
| --- | --- | --- |
| `GET` | `/passkeys/login/options` | Options for logging in with any passkey (guests) |
| `POST` | `/passkeys/login` | Log in with a passkey (guests) |
| `GET` | `/passkeys/confirm/options` | Options for confirming the password with one of the user's passkeys |
| `POST` | `/passkeys/confirm` | Confirm the password with a passkey |
| `GET` | `/user/passkeys/options` | Options for adding a passkey |
| `POST` | `/user/passkeys` | Add a passkey, with a `name` |
| `DELETE` | `/user/passkeys/{passkey}` | Delete one of the user's passkeys |

Every route except `DELETE` takes 6 requests a minute. Change it with `throttle(..)`. Each ceremony's options live in the session until the browser answers them, and an answer is accepted once.

A login answers `{"redirect": ..}` to JSON clients and redirects browsers, to the page the user wanted or else `redirect`. A confirmation sets `auth.password_confirmed_at` in the session, so password confirmation middleware such as Fortify's `RequirePassword` lets the user through.

## The client

```js
import { Passkeys } from '@laravel/passkeys'

await Passkeys.register({ name: 'My MacBook' }) // a logged-in user
await Passkeys.verify() // a guest, to log in
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `PASSKEYS_RELYING_PARTY_ID` | the host of `APP_URL` | The domain passkeys belong to |
| `PASSKEYS_ALLOWED_ORIGINS` | `APP_URL` | Origins that may complete ceremonies, separated by commas |
| `PASSKEYS_USER_HANDLE_SECRET` | `APP_KEY` | The secret that opaque user handles are derived from. Changing it orphans every passkey |
| `PASSKEYS_TIMEOUT` | `60000` | How long browsers wait for the user, in milliseconds |

## What's checked

Registration and login follow WebAuthn Level 3's ceremonies:

- The client data's type, challenge, and origin.
- The relying party ID hash, and that the user was present and verified (a biometric or PIN).
- The credential ID.
- The signature over the authenticator data and client data, with an ES256 or RS256 key.
- That the signature counter goes up, which catches cloned authenticators.
- For discoverable passkeys, the user handle.

As in laravel/passkeys, only the `none` attestation format is accepted: passkeys are trusted for the keys they hold, not for the hardware that holds them. A failed check answers a validation error on `credential`. Its reason goes to the debug log.

## Customizing

| Method | |
| --- | --- |
| `redirect("/dashboard")` | Where users go after logging in |
| `throttle(Some(Limit::per_minute(10)))` | The rate limit of each route, or `None` |
| `authorize_login_using(..)` | Refuse a user who proved a passkey, such as a suspended account, as `Passkeys::authorizeLoginUsing` does |
| `respond(Action::Login, ..)` | Replace a response, as binding a response contract does |
| `ignore_routes()` | Register the routes yourself with `passkeys.routes(route)` or the public `handlers` |
| `ignore_migrations()` | Create the `passkeys` table yourself, with a text `user_id` for users keyed by text |

`Passkeys` also has the actions the routes use: `registration_options`, `store`, `verification_options`, `verify` (which scopes verification to a user, for confirming sensitive actions), `delete`, `passkeys_of`, and `has_passkeys`. `Passkey::authenticator()` names the authenticator that holds a passkey, such as "iCloud Keychain" or "1Password".

## Events

`PasskeyRegistered`, `PasskeyVerified`, and `PasskeyDeleted`, from `laravel_passkeys::events`, each with the `user` and the `passkey`:

```rust
events.listen(async |event: Event<PasskeyRegistered<User>>| {
    tracing::info!(user = event.user.id, passkey = event.passkey.name, "passkey added");
});
```

## Testing

Run the package's own tests with:

```shell
cargo test --all-features
```

The tests register and log in with a software authenticator, a P-256 key that builds attestation objects and signs assertions as a platform authenticator does.

## Compared with laravel/passkeys

The same:

- The routes, paths, request fields, JSON responses, statuses, and session keys, so the `@laravel/passkeys` client works unchanged.
- The ceremony options: discoverable credentials, required user verification, ES256 and RS256, no attestation, and excluded credentials.
- The `passkeys` table, the login authorization callback, the authenticator names, and the events.

Different:

- `Passkeys` is a builder you register as a provider. The settings come from the environment, not a published config file.
- The stored credential is this package's own JSON, so it can't be shared with a PHP application's database.
- A failed WebAuthn check answers a validation error rather than an exception.
- A `user_id` of text, for users keyed by UUIDs or ULIDs, has no foreign key.

## License

MIT. See [LICENSE](LICENSE).
