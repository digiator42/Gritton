#![no_main]

use gritton::http::request::Request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = Request::parse_bytes(data) {
        // Exercise the downstream body parsers on attacker-controlled bytes too.
        let _ = req.parse_form_body();
        let _ = req.parse_json_body::<gritton::deps::serde_json::Value>();
    }
});
