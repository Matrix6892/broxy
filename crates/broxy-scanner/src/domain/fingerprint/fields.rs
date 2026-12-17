//! Canonical credential, identity, host, and query-parameter field name predicates.

const HOST_EXACT: &[&str] = &[
    "peer", "host", "hostname", "clientip", "ip", "ipaddress", "remoteaddr", "remoteaddress",
    "servername", "sourceip", "remoteip", "peerip", "serverip",
];
const HOST_SUFFIXES: &[&str] = &[
    "host", "hostname", "ip", "ipaddress", "remoteaddr", "remoteaddress",
];

const IDENTITY_EXACT: &[&str] = &[
    "account", "tenant", "customer", "organization", "author", "maintainer", "contact", "username", "owner", "login", "user", "email", "phone", "phonenumber",
    "fullname", "displayname", "firstname", "lastname", "surname",
    "userid", "accountid", "sessionid", "devicename", "computername", "machinename",
];
const IDENTITY_SUFFIXES: &[&str] = &[
    "username", "login", "email", "phone", "phonenumber",
    "fullname", "displayname", "firstname", "lastname", "surname",
    "userid", "accountid", "sessionid", "devicename", "computername", "machinename",
];

// Shared with the text prefilter, which expands separators at construction time.
pub(in crate::domain) const CREDENTIALS: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "cvv", "cvc", "otp", "totp", "secret",
    "secret_key", "api_key", "x_api_key", "access_key", "access_token", "auth_token", "session_token",
    "csrf_token", "client_secret", "private_key", "token", "authorization", "bearer_token", "refresh_token",
    "id_token", "signing_key", "webhook_secret", "bot_token", "cookie", "set_cookie", "hmac_key",
    "encryption_key", "master_key", "x_auth_token", "aws_secret_access_key", "aws_session_token", "aws_access_key_id",
];
const SENSITIVE_SUFFIXES: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "secret", "secretkey", "apikey",
    "accesskey", "accesstoken", "authtoken", "sessiontoken", "csrftoken", "privatekey",
    "token", "authorization", "bearertoken", "refreshtoken", "idtoken", "signingkey",
    "webhooksecret", "bottoken", "cookie", "hmackey", "encryptionkey", "masterkey",
];

fn folded(key: &str) -> impl Iterator<Item = u8> + '_ {
    key.bytes().filter(|b| !matches!(b, b'_' | b'-')).map(|b| b.to_ascii_lowercase())
}

// Use the same two Unicode equivalents as the literal grammar, only for comparisons.
// Spans and the bytes retained by the vault always refer to the original input.
pub(in crate::domain) fn field_name(key: &str) -> std::borrow::Cow<'_, str> {
    if key.is_ascii() {
        std::borrow::Cow::Borrowed(key)
    } else {
        std::borrow::Cow::Owned(key.replace('ſ', "s").replace('K', "k"))
    }
}

fn matches_field(key: &str, exact: &[&str], suffixes: &[&str]) -> bool {
    let folded_key = field_name(key);
    let key = folded_key.as_ref();
    if exact.iter().any(|t| folded(key).eq(folded(t))) { return true; }
    key.as_bytes().windows(2).enumerate().any(|(i, pair)| {
        let [prev, curr] = pair else { return false };
        let split = matches!(prev, b'_' | b'-' | b'.')
            || prev.is_ascii_lowercase() && curr.is_ascii_uppercase();
        split && !matches!(curr, b'_' | b'-') && key.get(i + 1..).is_some_and(|tail|
            suffixes.iter().any(|t| folded(tail).eq(t.bytes())))
    })
}

/// Returns true for host or IP address field names (exact or word-boundary suffix).
pub fn host_key(key: &str) -> bool {
    matches_field(key, HOST_EXACT, HOST_SUFFIXES)
}

/// Canonical credential field predicate shared by scanner and JSON/HTTP wrappers.
pub fn sensitive_key(key: &str) -> bool {
    folded(key).eq(b"pin".iter().copied()) || matches_field(key, CREDENTIALS, SENSITIVE_SUFFIXES)
}

/// A direct personal identifier, independent of the surrounding object.
pub fn identity_key(key: &str) -> bool {
    host_key(key) || matches_field(key, IDENTITY_EXACT, IDENTITY_SUFFIXES)
}

pub(in crate::domain) fn bare_colon_identity(key: &str) -> bool {
    host_key(key)
        || matches_field(
            key,
            &["email", "username", "login", "phone"],
            &["email", "username", "login", "phone"],
        )
}

/// Credential or personal parameter in a URL query string.
pub(in crate::domain) fn query_sensitive_key(key: &str) -> bool {
    matches_field(
        key,
        &[
            "key", "auth", "sig", "signature",
            "xamzsignature", "xamzcredential", "xamzsecuritytoken",
        ],
        &[],
    ) || sensitive_key(key)
        || identity_key(key)
}
