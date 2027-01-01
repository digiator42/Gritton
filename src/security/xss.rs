use std::fmt;
use std::str::FromStr;

/// A wrapper around a String that has NOT been sanitized.
/// It cannot be printed or converted to a byte array directly.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UntrustedString(String);

#[allow(clippy::inherent_to_string, clippy::inherent_to_string_shadow_display)]
impl UntrustedString {
    /// Creates a new UntrustedString. Only the Kernel should do this
    /// during the Request Parsing phase.
    pub fn new(s: String) -> Self {
        UntrustedString(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Converts an UntrustedString into a String.
    pub fn to_string(self) -> String {
        self.0
    }

    /// Parses the untrusted string into any target type that implements `FromStr`.
    ///
    /// This delegates directly to standard string parsing, returning a `Result`
    /// containing the target type or the type's associated parsing error.
    pub fn parse<T>(&self) -> Result<T, T::Err>
    where
        T: FromStr,
    {
        self.0.parse::<T>()
    }
}

impl fmt::Display for UntrustedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A wrapper around raw request bytes that have NOT been parsed or sanitized.
///
/// Same contract as [`UntrustedString`], for the byte-oriented surfaces
/// (request body, WebSocket frames): the raw accessors are there for
/// developers who know what they are doing, the taint type is there so the
/// provenance is visible at the handler boundary and agents encode/parse
/// before use (see SKILL.md §1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct UntrustedBytes(Vec<u8>);

impl UntrustedBytes {
    /// Creates an UntrustedBytes from raw network bytes. The kernel does this
    /// during request parsing; app code may too (tests, hand-built requests).
    pub fn new(bytes: Vec<u8>) -> Self {
        UntrustedBytes(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as UTF-8, if they are valid UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// Converts into the raw `Vec<u8>`. The escape hatch, mirroring
    /// `UntrustedString::to_string`.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Parses the bytes as JSON into any `DeserializeOwned` target.
    pub fn parse<T>(&self) -> Result<T, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_slice(&self.0)
    }
}

impl std::ops::Deref for UntrustedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for UntrustedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for UntrustedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        UntrustedBytes(bytes)
    }
}

impl From<&[u8]> for UntrustedBytes {
    fn from(bytes: &[u8]) -> Self {
        UntrustedBytes(bytes.to_vec())
    }
}

impl From<UntrustedBytes> for Vec<u8> {
    fn from(bytes: UntrustedBytes) -> Self {
        bytes.0
    }
}

impl PartialEq<Vec<u8>> for UntrustedBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        &self.0 == other
    }
}

impl PartialEq<&[u8]> for UntrustedBytes {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0.as_slice() == *other
    }
}

/// A wrapper around a parsed-but-unsanitized JSON `Value`.
///
/// Parsing JSON makes it *structured*, not *safe*: the strings inside are
/// still attacker-controlled. Same permissive contract as
/// [`UntrustedString`] — `as_value`/`into_value` are there when the caller
/// knows the value has been handled; agents should parse/encode first.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UntrustedJson(serde_json::Value);

impl UntrustedJson {
    /// Creates an UntrustedJson from a raw parsed value. The kernel does this
    /// in `RequestContext::json_body`.
    pub fn new(value: serde_json::Value) -> Self {
        UntrustedJson(value)
    }

    pub fn as_value(&self) -> &serde_json::Value {
        &self.0
    }

    /// Converts into the raw `Value`. The escape hatch.
    pub fn into_value(self) -> serde_json::Value {
        self.0
    }

    /// Deserializes the value into any `DeserializeOwned` target.
    pub fn parse<T>(&self) -> Result<T, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_value(self.0.clone())
    }
}

impl std::ops::Deref for UntrustedJson {
    type Target = serde_json::Value;

    fn deref(&self) -> &serde_json::Value {
        &self.0
    }
}

impl From<serde_json::Value> for UntrustedJson {
    fn from(value: serde_json::Value) -> Self {
        UntrustedJson(value)
    }
}

impl From<UntrustedJson> for serde_json::Value {
    fn from(value: UntrustedJson) -> Self {
        value.0
    }
}

impl fmt::Display for UntrustedJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The inner safe string for HTML rendering.
/// It can only be created by passing an UntrustedString through the sanitizer.
#[derive(Debug, Clone, Default)]
pub struct SafeHtml(String);

impl SafeHtml {
    /// Allows the inner string to be converted to bytes for the raw TCP response.
    /// This is used internally by the Response Writer.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

// Implement Display for SafeHtml so it can be easily used in templates/format!
impl fmt::Display for SafeHtml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub struct Sanitizer;

impl Sanitizer {
    /// The "Gatekeeper" function for rendering text inside HTML templates.
    /// Protects against Cross-Site Scripting (XSS) context injections.
    ///
    /// Delegates to the `html-escape` crate's `encode_safe` set
    /// (`&<>"'/` — the exact mapping this function historically hand-rolled),
    /// so output is byte-identical to the previous implementation. For
    /// context-specific encoding prefer the narrower methods below.
    pub fn encode(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_safe(untrusted).into_owned())
    }

    /// Encodes for an HTML text node: only `&`, `<`, `>` are escaped
    /// (quotes and `/` pass through — they are inert in text content).
    pub fn encode_text(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_text(untrusted).into_owned())
    }

    /// Encodes for a double-quoted attribute value (`&<>"`).
    pub fn encode_double_quoted_attribute(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_double_quoted_attribute(untrusted).into_owned())
    }

    /// Encodes for a single-quoted attribute value (`&<>'`).
    pub fn encode_single_quoted_attribute(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_single_quoted_attribute(untrusted).into_owned())
    }

    /// Encodes for either quoted attribute style (`&<>"'`).
    pub fn encode_quoted_attribute(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_quoted_attribute(untrusted).into_owned())
    }

    /// Encodes for an unquoted attribute value (whitespace and other
    /// delimiters are entity-encoded too). Prefer quoted attributes in
    /// templates; this exists for markup that cannot quote.
    pub fn encode_unquoted_attribute(untrusted: &str) -> SafeHtml {
        SafeHtml(::html_escape::encode_unquoted_attribute(untrusted).into_owned())
    }

    /// Decodes HTML entities (`&lt;`, `&#x27;`, …) back to plain text via
    /// the `html-escape` crate. Inverse of the encoders above; the result
    /// is still untrusted text, not safe HTML.
    pub fn html_decode(encoded_str: &str) -> String {
        ::html_escape::decode_html_entities(encoded_str).into_owned()
    }

    /// Safely decodes percent-encoded query parameter input strings back into plain text.
    /// e.g., converts "%3A49" -> ":49" so the backend engines receive correct values.
    pub fn url_decode(encoded_str: &str) -> String {
        ::urlencoding::decode(encoded_str)
            .map(|cow| cow.into_owned())
            .unwrap_or_else(|_| encoded_str.to_string())
    }

    /// Encodes a plain string slice for safe use within URL query strings.
    pub fn url_encode(plain_str: &str) -> String {
        ::urlencoding::encode(plain_str).into_owned()
    }

    /// Allow to trust outgoing hardcoded strings bypassing entity encoding
    /// e.g., Sanitizer::trust("<h1>Welcome Matrix Dashboard</h1>")
    pub fn trust(safe_str: &str) -> SafeHtml {
        SafeHtml(safe_str.to_string())
    }
}
