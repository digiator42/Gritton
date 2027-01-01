//! `validator` integration (feature `validator` only — see the
//! `required-features` gate on this test target in Cargo.toml).
//!
//! `gritton::Validate` re-exports the `validator` derive, so DTOs get
//! sanitization (`#[derive(GritSanitizer)]` + `#[clean(..)]`) and
//! structural validation (`#[validate(..)]`) without depending on the
//! `validator` crate directly. `ctx.validated_json::<T>()` runs both:
//! deserialize -> sanitize in place -> validate.

use gritton::routing::RequestContext;
use gritton::security::xss::{UntrustedBytes, UntrustedString};

#[derive(serde::Deserialize, gritton::GritSanitizer, gritton::Validate)]
struct Signup {
    #[clean(trim)]
    #[validate(length(min = 3))]
    name: String,
}

#[test]
fn validated_json_sanitizes_then_validates() {
    let runtime = gritton::deps::tokio::runtime::Runtime::new().unwrap();
    let mut ctx = RequestContext::new();
    ctx.content_type = Some(UntrustedString::new("application/json".to_string()));

    // Trims to "ab" (len 2) -> validation rejects after sanitizing.
    ctx.raw_body = UntrustedBytes::new(br#"{"name":"  ab  "}"#.to_vec());
    assert!(runtime.block_on(ctx.validated_json::<Signup>()).is_err());

    ctx.raw_body = UntrustedBytes::new(br#"{"name":"  alice  "}"#.to_vec());
    let ok = runtime
        .block_on(ctx.validated_json::<Signup>())
        .expect("valid payload passes");
    assert_eq!(ok.name, "alice");
}
