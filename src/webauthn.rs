//! WebAuthn ceremonies: the options a browser passes to `navigator.credentials`, and the checks
//! of what it sends back ([WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), sections 7.1 and
//! 7.2).
//!
//! Like laravel/passkeys, only the `none` attestation format is accepted: passkeys are trusted for
//! the keys they hold, not for the hardware that holds them.

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use p256::ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::cbor::{self, Cbor};

/// COSE algorithm identifiers: ECDSA with SHA-256 on P-256, and RSASSA-PKCS1-v1_5 with SHA-256.
pub const ES256: i64 = -7;
pub const RS256: i64 = -257;

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Encodes bytes as unpadded base64url, as WebAuthn's JSON does.
#[must_use]
pub fn base64url(bytes: &[u8]) -> String {
    BASE64URL.encode(bytes)
}

/// Decodes base64url, with or without padding.
///
/// # Errors
///
/// Fails when `text` isn't base64url.
pub fn from_base64url(text: &str) -> Result<Vec<u8>, Invalid> {
    BASE64URL
        .decode(text)
        .map_err(|_| Invalid("The credential isn't encoded correctly."))
}

/// Why a ceremony's response was refused. The message is for logs; users see a general one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Invalid {}

/// The relying party: the site passkeys belong to, and the origins that may use them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// The relying party ID, a domain such as `example.com`.
    pub id: String,
    /// The origins that may complete ceremonies, such as `https://example.com`.
    pub origins: Vec<String>,
    /// How long the browser waits for the user, in milliseconds.
    pub timeout: u64,
}

/// The options of a registration ceremony, kept in the session between the two requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationOptions {
    /// The random challenge, base64url.
    pub challenge: String,
    /// The relying party ID.
    pub rp_id: String,
    /// The user handle, base64url.
    pub user_id: String,
    /// The user's username, such as their email address.
    pub user_name: String,
    /// The name the authenticator shows for the user.
    pub user_display_name: String,
    /// The IDs of the user's passkeys, which the authenticator shouldn't create again.
    pub exclude_credentials: Vec<String>,
    /// How long the browser waits, in milliseconds.
    pub timeout: u64,
    /// When the options stop being accepted, as Unix seconds: the timeout, and a minute's grace.
    #[serde(default)]
    pub expires_at: i64,
}

impl CreationOptions {
    /// New options with a random challenge.
    ///
    /// # Errors
    ///
    /// Fails when the operating system can't provide random bytes.
    pub fn new(
        rp: &RelyingParty,
        user_handle: &[u8],
        user_name: String,
        user_display_name: String,
        exclude_credentials: Vec<String>,
    ) -> Result<Self, getrandom::Error> {
        Ok(Self {
            challenge: challenge()?,
            rp_id: rp.id.clone(),
            user_id: base64url(user_handle),
            user_name,
            user_display_name,
            exclude_credentials,
            timeout: rp.timeout,
            expires_at: expires_at(rp.timeout),
        })
    }

    /// The `PublicKeyCredentialCreationOptions` JSON that the browser passes to
    /// `navigator.credentials.create`: a discoverable credential, user verification, ES256 or
    /// RS256 keys, and no attestation.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut options = json!({
            "rp": { "name": self.rp_id, "id": self.rp_id },
            "user": { "name": self.user_name, "id": self.user_id, "displayName": self.user_display_name },
            "challenge": self.challenge,
            "pubKeyCredParams": [
                { "type": "public-key", "alg": ES256 },
                { "type": "public-key", "alg": RS256 },
            ],
            "timeout": self.timeout,
            "authenticatorSelection": {
                "requireResidentKey": true,
                "userVerification": "required",
                "residentKey": "required",
            },
            "attestation": "none",
        });
        if !self.exclude_credentials.is_empty() {
            options["excludeCredentials"] = descriptors(&self.exclude_credentials);
        }
        options
    }
}

/// The options of an authentication ceremony, kept in the session between the two requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOptions {
    /// The random challenge, base64url.
    pub challenge: String,
    /// The relying party ID.
    pub rp_id: String,
    /// The IDs of the passkeys that may answer, or none for any of the user's discoverable ones.
    pub allow_credentials: Vec<String>,
    /// How long the browser waits, in milliseconds.
    pub timeout: u64,
    /// When the options stop being accepted, as Unix seconds: the timeout, and a minute's grace.
    #[serde(default)]
    pub expires_at: i64,
}

impl RequestOptions {
    /// New options with a random challenge.
    ///
    /// # Errors
    ///
    /// Fails when the operating system can't provide random bytes.
    pub fn new(rp: &RelyingParty, allow_credentials: Vec<String>) -> Result<Self, getrandom::Error> {
        Ok(Self {
            challenge: challenge()?,
            rp_id: rp.id.clone(),
            allow_credentials,
            timeout: rp.timeout,
            expires_at: expires_at(rp.timeout),
        })
    }

    /// The `PublicKeyCredentialRequestOptions` JSON that the browser passes to
    /// `navigator.credentials.get`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut options = json!({
            "challenge": self.challenge,
            "rpId": self.rp_id,
            "userVerification": "required",
            "timeout": self.timeout,
        });
        if !self.allow_credentials.is_empty() {
            options["allowCredentials"] = descriptors(&self.allow_credentials);
        }
        options
    }
}

fn descriptors(ids: &[String]) -> Value {
    Value::Array(ids.iter().map(|id| json!({ "type": "public-key", "id": id })).collect())
}

fn expires_at(timeout: u64) -> i64 {
    let seconds = i64::try_from(timeout.div_ceil(1000)).unwrap_or(i64::MAX);
    laravel::now()
        .timestamp()
        .as_second()
        .saturating_add(seconds)
        .saturating_add(60)
}

fn check_expiry(expires_at: i64) -> Result<(), Invalid> {
    if laravel::now().timestamp().as_second() > expires_at {
        return Err(Invalid("The ceremony's options have expired."));
    }
    Ok(())
}

fn challenge() -> Result<String, getrandom::Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(base64url(&bytes))
}

/// A passkey as the relying party stores it: its public key and what the authenticator said about
/// it. The `credential` JSON column of [`Passkey`](crate::Passkey) holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, laravel::db::Json)]
pub struct StoredCredential {
    /// The COSE public key, base64url.
    pub public_key: String,
    /// The key's COSE algorithm, [`ES256`] or [`RS256`].
    pub algorithm: i64,
    /// The signature counter the authenticator last reported.
    pub counter: u32,
    /// The authenticator's AAGUID, such as `fbfc3007-154e-4ecc-8c0b-6e020557d7bd`.
    pub aaguid: String,
    /// The user handle the passkey was created for, base64url.
    pub user_handle: String,
    /// How the browser reaches the authenticator, such as `internal` or `hybrid`.
    #[serde(default)]
    pub transports: Vec<String>,
    /// Whether the passkey may be synced to other devices.
    #[serde(default)]
    pub backup_eligible: bool,
    /// Whether the passkey is synced.
    #[serde(default)]
    pub backed_up: bool,
}

/// What a browser sends back from `navigator.credentials`, as its `toJSON` encodes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyCredential {
    /// The credential ID, base64url.
    pub id: String,
    /// The credential ID.
    pub raw_id: Vec<u8>,
    /// The authenticator's response.
    pub response: AuthenticatorResponse,
}

/// The response of a registration or an authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatorResponse {
    /// A new passkey.
    Attestation {
        /// The client data JSON, as the browser serialized it.
        client_data_json: Vec<u8>,
        /// The CBOR attestation object.
        attestation_object: Vec<u8>,
        /// How the browser reaches the authenticator.
        transports: Vec<String>,
    },
    /// A signature with an existing passkey.
    Assertion {
        /// The client data JSON, as the browser serialized it.
        client_data_json: Vec<u8>,
        /// The authenticator data the signature covers.
        authenticator_data: Vec<u8>,
        /// The signature.
        signature: Vec<u8>,
        /// The user handle of a discoverable passkey.
        user_handle: Option<Vec<u8>>,
    },
}

impl PublicKeyCredential {
    /// Reads a credential from its JSON.
    ///
    /// # Errors
    ///
    /// Fails when the JSON isn't a public key credential.
    pub fn from_json(value: &Value) -> Result<Self, Invalid> {
        const FORMAT: Invalid = Invalid("Invalid credential format.");
        let object = value.as_object().ok_or(FORMAT)?;
        let text = |object: &Map<String, Value>, key: &str| object.get(key).and_then(Value::as_str).map(str::to_owned);

        let id = text(object, "id").ok_or(FORMAT)?;
        let raw_id = from_base64url(&text(object, "rawId").ok_or(FORMAT)?)?;
        if text(object, "type").as_deref() != Some("public-key") || from_base64url(&id)? != raw_id {
            return Err(FORMAT);
        }
        let response = object.get("response").and_then(Value::as_object).ok_or(FORMAT)?;
        let bytes = |key: &str| text(response, key).map(|value| from_base64url(&value)).transpose();
        let client_data_json = bytes("clientDataJSON")?.ok_or(FORMAT)?;

        let response = if let Some(attestation_object) = bytes("attestationObject")? {
            AuthenticatorResponse::Attestation {
                client_data_json,
                attestation_object,
                transports: response
                    .get("transports")
                    .and_then(Value::as_array)
                    .map(|transports| transports.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                    .unwrap_or_default(),
            }
        } else {
            AuthenticatorResponse::Assertion {
                client_data_json,
                authenticator_data: bytes("authenticatorData")?.ok_or(FORMAT)?,
                signature: bytes("signature")?.ok_or(FORMAT)?,
                user_handle: bytes("userHandle")?.filter(|handle| !handle.is_empty()),
            }
        };

        Ok(Self { id, raw_id, response })
    }
}

/// The authenticator data: what the authenticator signs about itself and the ceremony.
struct AuthenticatorData {
    rp_id_hash: [u8; 32],
    flags: u8,
    counter: u32,
    attested: Option<AttestedCredential>,
}

struct AttestedCredential {
    aaguid: [u8; 16],
    id: Vec<u8>,
    public_key: Vec<u8>,
}

fn parse_authenticator_data(data: &[u8]) -> Result<AuthenticatorData, Invalid> {
    const MALFORMED: Invalid = Invalid("The authenticator data is malformed.");
    if data.len() < 37 {
        return Err(MALFORMED);
    }
    let rp_id_hash: [u8; 32] = data[..32].try_into().map_err(|_| MALFORMED)?;
    let flags = data[32];
    let counter = u32::from_be_bytes(data[33..37].try_into().map_err(|_| MALFORMED)?);
    let mut rest = &data[37..];

    let attested = if flags & AT == 0 {
        None
    } else {
        if rest.len() < 18 {
            return Err(MALFORMED);
        }
        let aaguid: [u8; 16] = rest[..16].try_into().map_err(|_| MALFORMED)?;
        let length = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if length > 1023 || rest.len() < 18 + length {
            return Err(MALFORMED);
        }
        let id = rest[18..18 + length].to_vec();
        rest = &rest[18 + length..];
        let (_, used) = cbor::decode(rest).map_err(|_| MALFORMED)?;
        let public_key = rest[..used].to_vec();
        rest = &rest[used..];
        Some(AttestedCredential { aaguid, id, public_key })
    };
    if flags & ED != 0 {
        let (_, used) = cbor::decode(rest).map_err(|_| MALFORMED)?;
        rest = &rest[used..];
    }
    if !rest.is_empty() || (flags & BS != 0 && flags & BE == 0) {
        return Err(MALFORMED);
    }

    Ok(AuthenticatorData {
        rp_id_hash,
        flags,
        counter,
        attested,
    })
}

/// Checks the client data: the ceremony type, the challenge, and the origin.
fn check_client_data(json: &[u8], kind: &str, challenge: &str, rp: &RelyingParty) -> Result<(), Invalid> {
    let data: Value = serde_json::from_slice(json).map_err(|_| Invalid("The client data is malformed."))?;
    if data["type"].as_str() != Some(kind) {
        return Err(Invalid("The client data is for another ceremony."));
    }
    let sent = data["challenge"].as_str().map(from_base64url).transpose()?;
    let expected = from_base64url(challenge)?;
    if !sent.is_some_and(|sent| bool::from(sent.ct_eq(&expected))) {
        return Err(Invalid("The challenge doesn't match."));
    }
    let origin = data["origin"].as_str().unwrap_or_default().trim_end_matches('/');
    if !rp.origins.iter().any(|allowed| allowed.trim_end_matches('/') == origin) {
        return Err(Invalid("The origin isn't allowed."));
    }
    if data["crossOrigin"].as_bool() == Some(true) {
        return Err(Invalid("Cross-origin ceremonies aren't allowed."));
    }

    Ok(())
}

fn check_flags(data: &AuthenticatorData, rp_id: &str) -> Result<(), Invalid> {
    if !bool::from(data.rp_id_hash.ct_eq(&Sha256::digest(rp_id.as_bytes())[..])) {
        return Err(Invalid("The relying party ID doesn't match."));
    }
    if data.flags & UP == 0 {
        return Err(Invalid("The user wasn't present."));
    }
    if data.flags & UV == 0 {
        return Err(Invalid("The user wasn't verified."));
    }

    Ok(())
}

/// Checks a registration's response against its options, and returns the new passkey's ID
/// (base64url) and what to store about it.
///
/// # Errors
///
/// Fails when any check of WebAuthn's registration ceremony fails.
pub fn verify_registration(
    credential: &PublicKeyCredential,
    options: &CreationOptions,
    rp: &RelyingParty,
) -> Result<(String, StoredCredential), Invalid> {
    let AuthenticatorResponse::Attestation {
        client_data_json,
        attestation_object,
        transports,
    } = &credential.response
    else {
        return Err(Invalid("The response isn't a registration."));
    };
    check_expiry(options.expires_at)?;
    check_client_data(client_data_json, "webauthn.create", &options.challenge, rp)?;

    let attestation = cbor::decode_all(attestation_object).map_err(|_| Invalid("The attestation is malformed."))?;
    if attestation.text_key("fmt").and_then(Cbor::as_text) != Some("none")
        || attestation.text_key("attStmt") != Some(&Cbor::Map(Vec::new()))
    {
        return Err(Invalid("Only the `none` attestation format is accepted."));
    }
    let auth_data = attestation
        .text_key("authData")
        .and_then(Cbor::as_bytes)
        .ok_or(Invalid("The attestation is malformed."))?;
    let data = parse_authenticator_data(auth_data)?;
    check_flags(&data, &options.rp_id)?;

    let attested = data
        .attested
        .as_ref()
        .ok_or(Invalid("The attestation has no credential."))?;
    if attested.id != credential.raw_id {
        return Err(Invalid("The credential ID doesn't match."));
    }
    let algorithm = PublicKey::from_cose(&attested.public_key)?.algorithm();

    Ok((
        base64url(&attested.id),
        StoredCredential {
            public_key: base64url(&attested.public_key),
            algorithm,
            counter: data.counter,
            aaguid: uuid(&attested.aaguid),
            user_handle: options.user_id.clone(),
            transports: transports.clone(),
            backup_eligible: data.flags & BE != 0,
            backed_up: data.flags & BS != 0,
        },
    ))
}

/// Checks an authentication's response against its options and the stored passkey, and returns
/// the passkey with its new counter and backup state.
///
/// # Errors
///
/// Fails when any check of WebAuthn's authentication ceremony fails, including a signature
/// counter that didn't go up, which suggests a cloned authenticator.
pub fn verify_assertion(
    credential: &PublicKeyCredential,
    options: &RequestOptions,
    stored: &StoredCredential,
    rp: &RelyingParty,
) -> Result<StoredCredential, Invalid> {
    let AuthenticatorResponse::Assertion {
        client_data_json,
        authenticator_data,
        signature,
        user_handle,
    } = &credential.response
    else {
        return Err(Invalid("The response isn't an authentication."));
    };
    check_expiry(options.expires_at)?;

    if !options.allow_credentials.is_empty() && !options.allow_credentials.contains(&base64url(&credential.raw_id)) {
        return Err(Invalid("The credential wasn't allowed."));
    }
    let expected_handle = from_base64url(&stored.user_handle)?;
    match user_handle {
        Some(handle) if !bool::from(handle.ct_eq(&expected_handle)) => {
            return Err(Invalid("The user handle doesn't match."));
        }
        None if options.allow_credentials.is_empty() => {
            return Err(Invalid("A discoverable credential must send its user handle."));
        }
        _ => {}
    }

    check_client_data(client_data_json, "webauthn.get", &options.challenge, rp)?;
    let data = parse_authenticator_data(authenticator_data)?;
    check_flags(&data, &options.rp_id)?;
    if (data.flags & BE != 0) != stored.backup_eligible {
        return Err(Invalid("The passkey's backup eligibility changed."));
    }

    let mut message = authenticator_data.clone();
    message.extend_from_slice(&Sha256::digest(client_data_json));
    PublicKey::from_cose(&from_base64url(&stored.public_key)?)?.verify(&message, signature)?;

    if (data.counter != 0 || stored.counter != 0) && data.counter <= stored.counter {
        return Err(Invalid("The signature counter didn't increase."));
    }

    Ok(StoredCredential {
        counter: data.counter,
        backed_up: data.flags & BS != 0,
        ..stored.clone()
    })
}

/// A credential's public key, from its COSE encoding.
enum PublicKey {
    Es256(p256::ecdsa::VerifyingKey),
    Rs256(rsa::pkcs1v15::VerifyingKey<Sha256>),
}

impl PublicKey {
    fn from_cose(bytes: &[u8]) -> Result<Self, Invalid> {
        const UNSUPPORTED: Invalid = Invalid("The public key isn't a supported ES256 or RS256 key.");
        let key = cbor::decode_all(bytes).map_err(|_| UNSUPPORTED)?;
        let int = |label| key.int_key(label).and_then(Cbor::as_integer);
        let bytes = |label| key.int_key(label).and_then(Cbor::as_bytes);

        match (int(1), int(3)) {
            (Some(2), Some(alg)) if alg == i128::from(ES256) => {
                let (Some(1), Some(x), Some(y)) = (int(-1), bytes(-2), bytes(-3)) else {
                    return Err(UNSUPPORTED);
                };
                if x.len() != 32 || y.len() != 32 {
                    return Err(UNSUPPORTED);
                }
                let point = [&[4u8][..], x, y].concat();
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(Self::Es256)
                    .map_err(|_| UNSUPPORTED)
            }
            (Some(3), Some(alg)) if alg == i128::from(RS256) => {
                let (Some(n), Some(e)) = (bytes(-1), bytes(-2)) else {
                    return Err(UNSUPPORTED);
                };
                let modulus = rsa::BigUint::from_bytes_be(n);
                if modulus.bits() < 2048 {
                    return Err(UNSUPPORTED);
                }
                let key = rsa::RsaPublicKey::new(modulus, rsa::BigUint::from_bytes_be(e)).map_err(|_| UNSUPPORTED)?;
                Ok(Self::Rs256(rsa::pkcs1v15::VerifyingKey::new(key)))
            }
            _ => Err(UNSUPPORTED),
        }
    }

    const fn algorithm(&self) -> i64 {
        match self {
            Self::Es256(_) => ES256,
            Self::Rs256(_) => RS256,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Invalid> {
        const BAD: Invalid = Invalid("The signature is invalid.");
        match self {
            Self::Es256(key) => {
                let signature = p256::ecdsa::Signature::from_der(signature).map_err(|_| BAD)?;
                key.verify(message, &signature).map_err(|_| BAD)
            }
            Self::Rs256(key) => {
                let signature = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| BAD)?;
                rsa::signature::Verifier::verify(key, message, &signature).map_err(|_| BAD)
            }
        }
    }
}

/// Formats 16 bytes as a UUID, such as an AAGUID.
fn uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_unpadded_and_decodes_either_way() {
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(from_base64url("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(from_base64url("-_8=").unwrap(), [0xfb, 0xff]);
        assert!(from_base64url("not base64!").is_err());
    }

    #[test]
    fn rs256_keys_verify_their_signatures() {
        use rsa::signature::{SignatureEncoding, Signer};
        use rsa::traits::PublicKeyParts;

        let private = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
        let public = private.to_public_key();
        // {1: 3, 3: -257, -1: n, -2: e}
        let n = public.n().to_bytes_be();
        let e = public.e().to_bytes_be();
        let mut cose = vec![0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59];
        cose.extend_from_slice(&u16::try_from(n.len()).unwrap().to_be_bytes());
        cose.extend_from_slice(&n);
        cose.push(0x21);
        cose.push(0x40 | u8::try_from(e.len()).unwrap());
        cose.extend_from_slice(&e);

        let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(private);
        let signature = signer.sign(b"message").to_vec();
        let key = PublicKey::from_cose(&cose).unwrap();

        assert_eq!(key.algorithm(), RS256);
        assert!(key.verify(b"message", &signature).is_ok());
        assert!(key.verify(b"another message", &signature).is_err());
    }

    #[test]
    fn uuids_are_formatted() {
        assert_eq!(uuid(&[0xab; 16]), "abababab-abab-abab-abab-abababababab");
    }

    #[test]
    fn short_authenticator_data_is_refused() {
        assert!(parse_authenticator_data(&[0; 36]).is_err());
        assert!(parse_authenticator_data(&[0; 38]).is_err(), "trailing bytes");
        assert!(parse_authenticator_data(&[0; 37]).is_ok());
    }

    #[test]
    fn credentials_are_read_from_json() {
        let credential = PublicKeyCredential::from_json(&json!({
            "id": "AQI",
            "rawId": "AQI",
            "type": "public-key",
            "response": { "clientDataJSON": "e30", "authenticatorData": "AA", "signature": "AA", "userHandle": "" },
        }))
        .unwrap();

        assert_eq!(credential.raw_id, [1, 2]);
        assert!(matches!(
            credential.response,
            AuthenticatorResponse::Assertion { user_handle: None, .. }
        ));
        assert!(PublicKeyCredential::from_json(&json!({ "id": "AQI", "rawId": "AQM", "type": "public-key" })).is_err());
    }
}
