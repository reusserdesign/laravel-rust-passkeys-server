//! The package's settings, a config section read from the environment.
//!
//! ```ini
//! # The site passkeys belong to. The host of APP_URL by default.
//! PASSKEYS_RELYING_PARTY_ID=example.com
//! # The origins that may use them. APP_URL by default.
//! PASSKEYS_ALLOWED_ORIGINS=https://example.com,https://app.example.com
//! # The secret that user handles are derived from. APP_KEY by default.
//! PASSKEYS_USER_HANDLE_SECRET=
//! # How long browsers wait for the user, in milliseconds.
//! PASSKEYS_TIMEOUT=60000
//! ```

use laravel::config::Env;

use crate::webauthn::RelyingParty;

/// The passkey settings.
#[derive(Debug, Clone, Default)]
pub struct PasskeysConfig {
    /// The relying party ID: the domain passkeys belong to. Read from `PASSKEYS_RELYING_PARTY_ID`,
    /// or else the host of `APP_URL`.
    pub relying_party_id: String,
    /// The origins that may complete ceremonies. Read from `PASSKEYS_ALLOWED_ORIGINS`, separated
    /// by commas, or else `APP_URL`.
    pub allowed_origins: Vec<String>,
    /// The secret that user handles are derived from. Read from `PASSKEYS_USER_HANDLE_SECRET`,
    /// or else `APP_KEY`. Changing it orphans every passkey.
    pub user_handle_secret: Option<String>,
    /// How long browsers wait for the user, in milliseconds. Read from `PASSKEYS_TIMEOUT`, 60000
    /// by default.
    pub timeout: u64,
}

impl PasskeysConfig {
    /// The settings in `env`.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let app_url = env
            .get::<String>("APP_URL")
            .unwrap_or_else(|| "http://localhost".to_owned());
        let origins: Vec<String> = env
            .get::<String>("PASSKEYS_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_owned)
            .collect();

        Self {
            relying_party_id: env
                .get::<String>("PASSKEYS_RELYING_PARTY_ID")
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| host(&app_url))
                .to_ascii_lowercase(),
            allowed_origins: if origins.is_empty() {
                vec![origin(&app_url)]
            } else {
                origins.iter().map(|allowed| origin(allowed)).collect()
            },
            user_handle_secret: env
                .get::<String>("PASSKEYS_USER_HANDLE_SECRET")
                .filter(|secret| !secret.is_empty()),
            timeout: env
                .get::<u64>("PASSKEYS_TIMEOUT")
                .filter(|timeout| *timeout > 0)
                .unwrap_or(60_000),
        }
    }

    /// The relying party these settings describe.
    ///
    /// # Errors
    ///
    /// Fails when there's no relying party ID or allowed origin.
    pub fn relying_party(&self) -> laravel::Result<RelyingParty> {
        if self.relying_party_id.is_empty() {
            return Err(laravel::abort_with(
                500,
                "Passkeys need a relying party ID: set APP_URL.",
            ));
        }
        if self.allowed_origins.is_empty() {
            return Err(laravel::abort_with(
                500,
                "At least one passkey allowed origin must be configured.",
            ));
        }

        Ok(RelyingParty {
            id: self.relying_party_id.clone(),
            origins: self.allowed_origins.clone(),
            timeout: self.timeout,
        })
    }

    /// The secret that user handles are derived from.
    ///
    /// # Errors
    ///
    /// Fails when neither `PASSKEYS_USER_HANDLE_SECRET` nor `APP_KEY` is set.
    pub fn user_handle_secret(&self) -> laravel::Result<String> {
        self.user_handle_secret
            .clone()
            .or_else(|| laravel::config().app.key.clone())
            .ok_or_else(|| laravel::abort_with(500, "Passkeys need a user handle secret: set APP_KEY."))
    }
}

/// The host of a URL, such as `example.com` for `https://example.com:8000/path`.
fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or_default().to_owned();
    }
    authority.split(':').next().unwrap_or_default().to_owned()
}

/// The origin of a URL as browsers send it: its scheme and host in lowercase, and its port unless
/// it's the scheme's default.
fn origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.trim_end_matches('/').to_ascii_lowercase();
    };
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let authority = match (scheme.as_str(), authority.rsplit_once(':')) {
        ("https", Some((host, "443"))) | ("http", Some((host, "80"))) => host.to_owned(),
        _ => authority,
    };

    format!("{scheme}://{authority}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relying_party_comes_from_app_url() {
        let config = PasskeysConfig::from_env(&Env::from_iter([("APP_URL", "https://acme.test:8443/app")]));

        assert_eq!(config.relying_party_id, "acme.test");
        assert_eq!(config.allowed_origins, ["https://acme.test:8443"]);
        assert_eq!(config.timeout, 60_000);
    }

    #[test]
    fn the_environment_overrides_it() {
        let config = PasskeysConfig::from_env(&Env::from_iter([
            ("APP_URL", "https://acme.test"),
            ("PASSKEYS_RELYING_PARTY_ID", "example.com"),
            (
                "PASSKEYS_ALLOWED_ORIGINS",
                "https://example.com, https://app.example.com",
            ),
            ("PASSKEYS_TIMEOUT", "120000"),
        ]));

        assert_eq!(config.relying_party_id, "example.com");
        assert_eq!(
            config.allowed_origins,
            ["https://example.com", "https://app.example.com"]
        );
        assert_eq!(config.timeout, 120_000);
    }

    #[test]
    fn origins_are_normalized_as_browsers_send_them() {
        let config = PasskeysConfig::from_env(&Env::from_iter([
            ("APP_URL", "HTTPS://Acme.TEST:443/"),
            (
                "PASSKEYS_ALLOWED_ORIGINS",
                "http://localhost:80/app, http://localhost:8000",
            ),
        ]));

        assert_eq!(config.relying_party_id, "acme.test");
        assert_eq!(config.allowed_origins, ["http://localhost", "http://localhost:8000"]);
    }
}
