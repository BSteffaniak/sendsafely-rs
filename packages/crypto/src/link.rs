//! Secure links: `https://host/receive/?thread=…&packageCode=…#keyCode=…`.

use std::fmt;
use std::str::FromStr;

use sendsafely_models::PackageCode;
use url::Url;

use crate::{CryptoError, Keycode};

/// A SendSafely secure link.
///
/// The keycode lives in the URL fragment, which browsers never send to the
/// server. `Display` and `Debug` redact it; use [`SecureLink::expose_url`]
/// to obtain the shareable string.
#[derive(Clone, PartialEq, Eq)]
pub struct SecureLink {
    base: Url,
    package_code: PackageCode,
    keycode: Keycode,
}

impl SecureLink {
    /// Build a link from the base link returned by finalize (which already
    /// carries `packageCode` in its query) and the keycode.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::InvalidLink`] if the base is not a URL or lacks `packageCode`
    pub fn from_base(base_link: &str, keycode: Keycode) -> Result<Self, CryptoError> {
        let mut base =
            Url::parse(base_link.trim()).map_err(|_| CryptoError::InvalidLink("not a URL"))?;
        base.set_fragment(None);
        let package_code = query_value(&base, "packageCode")
            .ok_or(CryptoError::InvalidLink("missing packageCode"))?;
        Ok(Self {
            base,
            package_code: PackageCode::new(package_code),
            keycode,
        })
    }

    /// Build a link from a host and package code
    /// (`{host}/receive/?packageCode={code}`), as the official SDKs'
    /// `getPackageLink` does.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::InvalidLink`] if `host` is not a valid base URL
    pub fn for_package(
        host: &str,
        package_code: &PackageCode,
        keycode: Keycode,
    ) -> Result<Self, CryptoError> {
        let mut base =
            Url::parse(host.trim()).map_err(|_| CryptoError::InvalidLink("invalid host"))?;
        base.set_path("/receive/");
        base.set_fragment(None);
        base.query_pairs_mut()
            .clear()
            .append_pair("packageCode", package_code.as_str());
        Ok(Self {
            base,
            package_code: package_code.clone(),
            keycode,
        })
    }

    /// Parse a full secure link. Accepts `#keyCode=` and `#keycode=`.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::InvalidLink`] if the URL, `packageCode`, or keycode is missing
    pub fn parse(link: &str) -> Result<Self, CryptoError> {
        let url = Url::parse(link.trim()).map_err(|_| CryptoError::InvalidLink("not a URL"))?;
        let fragment = url
            .fragment()
            .ok_or(CryptoError::InvalidLink("missing #keyCode fragment"))?;
        let keycode = fragment
            .split('&')
            .find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                k.eq_ignore_ascii_case("keycode").then_some(v)
            })
            .ok_or(CryptoError::InvalidLink("missing keyCode in fragment"))?;
        let keycode =
            Keycode::parse(&percent_encoding::percent_decode_str(keycode).decode_utf8_lossy())
                .map_err(|_| CryptoError::InvalidLink("malformed keyCode"))?;
        let mut base = url.clone();
        base.set_fragment(None);
        Self::from_base(base.as_str(), keycode)
    }

    /// Extract every secure link from free text (emails, chat, clipboard).
    #[must_use]
    pub fn find_all(text: &str) -> Vec<Self> {
        text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '(' | ')'))
            .filter(|token| token.contains("/receive/") && token.contains("packageCode="))
            .filter_map(|token| Self::parse(token.trim_end_matches(['.', ',', ';'])).ok())
            .collect()
    }

    /// The package code.
    #[must_use]
    pub const fn package_code(&self) -> &PackageCode {
        &self.package_code
    }

    /// The keycode.
    #[must_use]
    pub const fn keycode(&self) -> &Keycode {
        &self.keycode
    }

    /// The host (`scheme://host[:port]`) the link points at.
    #[must_use]
    pub fn host(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    /// The `thread` query parameter, when present.
    #[must_use]
    pub fn thread(&self) -> Option<String> {
        query_value(&self.base, "thread")
    }

    /// The base link without the keycode fragment (safe to log).
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.base.as_str()
    }

    /// The full shareable link including the keycode. Treat as a secret.
    #[must_use]
    pub fn expose_url(&self) -> String {
        format!("{}#keyCode={}", self.base, self.keycode.expose())
    }
}

fn query_value(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

impl FromStr for SecureLink {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for SecureLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#keyCode=<redacted>", self.base)
    }
}

impl fmt::Debug for SecureLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureLink")
            .field("base", &self.base.as_str())
            .field("package_code", &self.package_code)
            .field("keycode", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "https://demo.sendsafely.com/receive/?thread=ABCD-1234&packageCode=cB3qQxjzvi7gRr8f#keyCode=Mtj1r_U6JsLsvbhi6xpd6GJCEIjCSdjOfQvlbYTZX5k";

    #[test]
    fn parse_and_round_trip() {
        let link = SecureLink::parse(LINK).unwrap();
        assert_eq!(link.package_code().as_str(), "cB3qQxjzvi7gRr8f");
        assert_eq!(link.thread().as_deref(), Some("ABCD-1234"));
        assert_eq!(link.host(), "https://demo.sendsafely.com");
        assert_eq!(link.expose_url(), LINK);
        assert!(!link.to_string().contains("Mtj1r"));
        assert!(!format!("{link:?}").contains("Mtj1r"));
    }

    #[test]
    fn accepts_lowercase_fragment_key() {
        let l = LINK.replace("#keyCode=", "#keycode=");
        assert!(SecureLink::parse(&l).is_ok());
    }

    #[test]
    fn rejects_missing_parts() {
        assert!(SecureLink::parse("https://x/receive/?packageCode=a").is_err());
        assert!(SecureLink::parse("https://x/receive/?thread=a#keyCode=abc").is_err());
        assert!(SecureLink::parse("not a url").is_err());
    }

    #[test]
    fn for_package_builds_official_shape() {
        let link = SecureLink::for_package(
            "https://demo.sendsafely.com",
            &PackageCode::new("code"),
            Keycode::parse("kc").unwrap(),
        )
        .unwrap();
        assert_eq!(
            link.expose_url(),
            "https://demo.sendsafely.com/receive/?packageCode=code#keyCode=kc"
        );
    }

    #[test]
    fn finds_links_in_text() {
        let text = format!("Hi,\nplease grab <{LINK}>. Also {LINK}, thanks.");
        let found = SecureLink::find_all(&text);
        assert_eq!(found.len(), 2);
    }

    proptest::proptest! {
        #[test]
        fn any_keycode_and_code_round_trip(code in "[A-Za-z0-9_-]{1,64}", seed in proptest::prelude::any::<u64>()) {
            use rand::SeedableRng as _;
            let keycode = Keycode::generate_with_rng(&mut rand::rngs::StdRng::seed_from_u64(seed));
            let link = SecureLink::for_package(
                "https://demo.sendsafely.com",
                &PackageCode::new(code.clone()),
                keycode.clone(),
            )
            .unwrap();
            let parsed = SecureLink::parse(&link.expose_url()).unwrap();
            proptest::prop_assert_eq!(parsed.package_code().as_str(), code.as_str());
            proptest::prop_assert_eq!(parsed.keycode(), &keycode);
        }

        #[test]
        fn parse_never_panics(input in ".{0,200}") {
            let _ = SecureLink::parse(&input);
            let _ = SecureLink::find_all(&input);
        }
    }
}
