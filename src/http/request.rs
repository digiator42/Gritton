use std::collections::HashMap;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, timeout_at, Instant};

use crate::http::form::{FormData, UploadedFile};
use crate::security::xss::{UntrustedBytes, UntrustedString};

/// HTTP request methods. The variant set is the RFC 9110 §9.1 core methods
/// (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`)
/// plus `PATCH` (RFC 5789). `TRACE`/`CONNECT` are representable so they
/// get a deliberate 405 (or an explicit route) instead of collapsing into
/// `UNKNOWN` with every other unrecognized token; note `CONNECT` still
/// cannot be *served* as a tunnel — its request-target is authority-form,
/// which this origin-form router does not route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    GET,
    POST,
    PUT,
    PATCH,
    DELETE,
    OPTIONS,
    HEAD,
    CONNECT,
    TRACE,
    UNKNOWN,
}

/// Hard cap on total request size (head + body), shared by the custom
/// parser and the hyper transport's body collector.
pub(crate) const MAX_REQUEST_SIZE: usize = 1024 * 1024;

impl HttpMethod {
    /// Parses a wire method token. Case-sensitive per RFC 9110;
    /// unrecognized tokens map to `UNKNOWN`.
    pub(crate) fn from_wire(token: &str) -> Self {
        match token {
            "GET" => HttpMethod::GET,
            "POST" => HttpMethod::POST,
            "PUT" => HttpMethod::PUT,
            "PATCH" => HttpMethod::PATCH,
            "DELETE" => HttpMethod::DELETE,
            "OPTIONS" => HttpMethod::OPTIONS,
            "HEAD" => HttpMethod::HEAD,
            "CONNECT" => HttpMethod::CONNECT,
            "TRACE" => HttpMethod::TRACE,
            _ => HttpMethod::UNKNOWN,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::GET => "GET",
            HttpMethod::POST => "POST",
            HttpMethod::PUT => "PUT",
            HttpMethod::PATCH => "PATCH",
            HttpMethod::DELETE => "DELETE",
            HttpMethod::OPTIONS => "OPTIONS",
            HttpMethod::HEAD => "HEAD",
            HttpMethod::CONNECT => "CONNECT",
            HttpMethod::TRACE => "TRACE",
            HttpMethod::UNKNOWN => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Debug, Clone)]
pub struct Request {
    pub method: HttpMethod,
    pub path: String,
    pub uri: String,
    pub headers: HashMap<String, Vec<UntrustedString>>,
    pub body: UntrustedBytes,
    pub query: HashMap<String, Vec<UntrustedString>>,
}

/// Form/query percent-decoding, backed by the `urlencoding` crate.
///
/// Semantics preserved from the previous hand-rolled decoder:
/// * `+` decodes to a space (application/x-www-form-urlencoded rule —
///   the crate itself preserves `+`, so it is pre-translated to `%20`);
/// * malformed `%` escapes pass through literally, valid ones still decode;
/// * a result that is not valid UTF-8 falls back to the original input;
/// * no allocation when the input contains neither `%` nor `+`.
///
/// For path segments use [`percent_decode_path`] instead: there `+` is a
/// literal plus, not a space.
pub fn percent_decode(input: &str) -> String {
    if !input.contains('%') && !input.contains('+') {
        return input.to_string();
    }
    let prepared: std::borrow::Cow<'_, str> = if input.contains('+') {
        std::borrow::Cow::Owned(input.replace('+', "%20"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    ::urlencoding::decode(&prepared)
        .map(|cow| cow.into_owned())
        .unwrap_or_else(|_| input.to_string())
}

/// Path percent-decoding (RFC 3986): `%XX` sequences decode, `+` stays a
/// literal plus. Same malformed-escape and invalid-UTF-8 fallbacks as
/// [`percent_decode`]. Used for the request path and RFC 2231 filenames,
/// where `+` has no special meaning.
pub fn percent_decode_path(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    ::urlencoding::decode(input)
        .map(|cow| cow.into_owned())
        .unwrap_or_else(|_| input.to_string())
}

/// Splits a request target (`/path?query`) into the canonicalized path and
/// multi-value query params. Shared by the custom parser and the hyper
/// transport shim so query/path semantics cannot drift between engines:
/// query keys/values use form decoding (`+` = space), the path uses
/// [`percent_decode_path`], then [`sanitize_path`] canonicalization.
pub fn split_path_and_query(
    full_path: &str,
) -> (String, HashMap<String, Vec<UntrustedString>>) {
    let mut query_params: HashMap<String, Vec<UntrustedString>> = HashMap::new();

    let raw_path = if let Some((base_path, query_str)) = full_path.split_once('?') {
        for pair in query_str.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = percent_decode(k);
                let val = UntrustedString::new(percent_decode(v));
                query_params.entry(key).or_default().push(val);
            }
        }
        percent_decode_path(base_path)
    } else {
        percent_decode_path(full_path)
    };

    (sanitize_path(&raw_path), query_params)
}

pub fn sanitize_path(path: &str) -> String {
    // Fast path: if path lacks '.' or '//', no canonicalization is needed
    if !path.contains('.') && !path.contains("//") {
        return path.to_string();
    }

    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }

    format!("/{}", segments.join("/"))
}

impl Request {
    pub fn new() -> Self {
        Request {
            method: HttpMethod::GET,
            path: String::new(),
            uri: String::new(),
            headers: HashMap::new(),
            body: UntrustedBytes::default(),
            query: HashMap::new(),
        }
    }

    /// Case-insensitive header lookup.
    ///
    /// A plain `headers.get(..)` is a trap here, because the map is populated two
    /// different ways:
    ///
    /// * `parse` lowercases every incoming name, so live traffic only ever has
    ///   `content-type`.
    /// * `fill` stores the caller's casing verbatim, so a `Request` built in a
    ///   test with `"Content-Type"` keeps the capital letters.
    ///
    /// HTTP header names are case-insensitive (RFC 9110 §5.1), so neither casing
    /// should be observable to a lookup. This checks the exact name first, then
    /// the lowercased form, then falls back to a scan for anything that differs
    /// only in case.
    pub fn header(&self, name: &str) -> Option<&Vec<UntrustedString>> {
        self.headers
            .get(name)
            .or_else(|| self.headers.get(&name.to_lowercase()))
            .or_else(|| {
                self.headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            })
    }

    pub fn fill(
        method: HttpMethod,
        path: String,
        uri: String,
        headers: HashMap<String, Vec<UntrustedString>>,
        body: Vec<u8>,
        query: HashMap<String, Vec<UntrustedString>>,
    ) -> Self {
        Request {
            method,
            path,
            uri,
            headers,
            body: UntrustedBytes::new(body),
            query,
        }
    }

    /// Validates framing headers before trusting any body bytes.
    /// Rejects CL+TE conflicts, multiple differing Content-Length values,
    /// chunked/unsupported Transfer-Encoding, and excessive header counts.
    fn parse_framing_headers(
        header_bytes: &[u8],
        max_lines: usize,
    ) -> Result<(usize, bool), String> {
        let h_str = std::str::from_utf8(header_bytes)
            .map_err(|_| "Invalid UTF-8 in headers".to_string())?;
        let mut lines = h_str.lines();
        let _request_line = lines
            .next()
            .ok_or_else(|| "Missing request line".to_string())?;

        let mut content_length: Option<usize> = None;
        let mut has_transfer_encoding = false;
        let mut is_expect_continue = false;
        let mut count = 0usize;

        for line in lines {
            count += 1;
            if count > max_lines {
                return Err("Too many headers".to_string());
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| "Malformed header line".to_string())?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "content-length" => {
                    let parsed = value
                        .parse::<usize>()
                        .map_err(|_| "Invalid Content-Length".to_string())?;
                    match content_length {
                        Some(prev) if prev != parsed => {
                            return Err("Conflicting Content-Length headers".to_string());
                        }
                        _ => content_length = Some(parsed),
                    }
                }
                "transfer-encoding" => has_transfer_encoding = true,
                "expect" if value.to_ascii_lowercase().contains("100-continue") => {
                    is_expect_continue = true;
                }
                _ => {}
            }
        }

        if has_transfer_encoding && content_length.is_some() {
            return Err("Conflicting Content-Length and Transfer-Encoding headers".to_string());
        }
        if has_transfer_encoding {
            return Err("Transfer-Encoding not supported".to_string());
        }

        Ok((content_length.unwrap_or(0), is_expect_continue))
    }

    pub async fn parse(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Result<Self, String> {
        const GROWTH_STEP: usize = 64 * 1024;
        const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
        const READ_TIMEOUT: Duration = Duration::from_secs(10);
        const MAX_HEADER_LINES: usize = 100;

        let mut total_read = 0usize;
        let mut header_end = None;
        let mut expect_continue_sent = false;
        let header_deadline = Instant::now() + HEADER_TIMEOUT;

        loop {
            if total_read == buffer.len() {
                if buffer.len() >= MAX_REQUEST_SIZE {
                    return Err("Request too large".to_string());
                }
                let new_len = (buffer.len() + GROWTH_STEP).min(MAX_REQUEST_SIZE);
                buffer.resize(new_len, 0);
            }

            let n = if header_end.is_none() {
                match timeout_at(header_deadline, stream.read(&mut buffer[total_read..])).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(format!("I/O Error: {}", e)),
                    Err(_) => {
                        return Err("Header read timeout exceeded after 10 seconds".to_string())
                    }
                }
            } else {
                match timeout(READ_TIMEOUT, stream.read(&mut buffer[total_read..])).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(format!("I/O Error: {}", e)),
                    Err(_) => return Err("Request timeout exceeded after 10 seconds".to_string()),
                }
            };

            if n == 0 {
                if total_read == 0 {
                    return Err("Empty request".to_string());
                }
                break;
            }

            total_read += n;

            if header_end.is_none() {
                if let Some(pos) = buffer[..total_read]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos);
                }
            }

            if let Some(h_end) = header_end {
                let (content_length, is_expect_continue) =
                    Self::parse_framing_headers(&buffer[..h_end], MAX_HEADER_LINES)?;

                if is_expect_continue && !expect_continue_sent {
                    expect_continue_sent = true;
                    let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                }

                let needed = h_end
                    .checked_add(4)
                    .and_then(|start| start.checked_add(content_length))
                    .ok_or_else(|| "Invalid Content-Length".to_string())?;
                if total_read >= needed {
                    break;
                }
            }
        }

        Self::parse_bytes(&buffer[..total_read])
    }

    /// Pure parser over a complete request buffer (headers + body). Used by the
    /// socket reader and by fuzzing; performs no I/O and has no timeouts.
    pub fn parse_bytes(buffer: &[u8]) -> Result<Self, String> {
        if buffer.len() > MAX_REQUEST_SIZE {
            return Err("Request too large".to_string());
        }

        let h_end = buffer
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "Malformed request".to_string())?;
        let (content_length, _) = Self::parse_framing_headers(&buffer[..h_end], 100)?;
        let body_start = h_end
            .checked_add(4)
            .ok_or_else(|| "Invalid Content-Length".to_string())?;
        let bytes_read = body_start
            .checked_add(content_length)
            .ok_or_else(|| "Invalid Content-Length".to_string())?;
        if buffer.len() < bytes_read {
            return Err("Incomplete body".to_string());
        }
        let header_section = std::str::from_utf8(&buffer[..h_end])
            .map_err(|_| "Invalid UTF-8 in headers".to_string())?;

        let body_bytes = if bytes_read > body_start {
            buffer[body_start..bytes_read].to_vec()
        } else {
            Vec::new()
        };

        let mut lines = header_section.lines();
        let request_line = lines
            .next()
            .ok_or_else(|| "Missing request line".to_string())?;
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 3 {
            return Err("Malformed request line".to_string());
        }

        let method = HttpMethod::from_wire(parts[0]);

        let (path, query_params) = split_path_and_query(parts[1]);
        let uri = path.clone();

        // Multi-value Headers (1B) — values are network input, so they arrive
        // tainted like query/form values, not as trusted `String`.
        let mut headers: HashMap<String, Vec<UntrustedString>> = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_lowercase();
                let val = UntrustedString::new(v.trim().to_string());
                headers.entry(key).or_default().push(val);
            }
        }

        Ok(Request {
            method,
            path,
            uri,
            headers,
            body: UntrustedBytes::new(body_bytes),
            query: query_params,
        })
    }

    pub fn parse_form_body(&self) -> FormData {
        let mut form_data = FormData::new();

        let content_type = match self.headers.get("content-type").and_then(|v| v.first()) {
            Some(ct) => ct.as_str(),
            None => return form_data,
        };

        if content_type.starts_with("application/x-www-form-urlencoded") {
            if let Ok(body_str) = std::str::from_utf8(&self.body) {
                for pair in body_str.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let key = crate::http::request::percent_decode(k);
                        let val = UntrustedString::new(crate::http::request::percent_decode(v));
                        form_data.fields.entry(key).or_default().push(val);
                    }
                }
            }
        } else if content_type.starts_with("multipart/form-data") {
            if let Some(boundary_idx) = content_type.find("boundary=") {
                let raw_boundary = content_type[boundary_idx + 9..]
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');

                let boundary = format!("--{}", raw_boundary);
                let boundary_bytes = boundary.as_bytes();

                let mut parts = Vec::new();
                let mut start = 0;

                while let Some(pos) = self.body[start..]
                    .windows(boundary_bytes.len())
                    .position(|w| w == boundary_bytes)
                {
                    let end = start + pos;
                    if end > start {
                        parts.push(&self.body[start..end]);
                    }
                    start = end + boundary_bytes.len();
                }

                for part in parts {
                    if part.is_empty() || part == b"\r\n" || part == b"--\r\n" {
                        continue;
                    }

                    if let Some(header_end) = part.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_part = &part[..header_end];
                        let data_part = &part[header_end + 4..];

                        let final_data = if data_part.ends_with(b"\r\n") {
                            &data_part[..data_part.len() - 2]
                        } else {
                            data_part
                        };

                        if let Ok(header_str) = std::str::from_utf8(header_part) {
                            let mut name = String::new();
                            let mut filename = None;
                            let mut part_content_type = "text/plain".to_string();

                            for line in header_str.lines() {
                                if line.to_lowercase().starts_with("content-disposition:") {
                                    if let Some(n_idx) = line.find("name=") {
                                        let rem = line[n_idx + 5..].trim_matches(';');
                                        name = rem
                                            .trim_matches('"')
                                            .split(';')
                                            .next()
                                            .unwrap_or("")
                                            .to_string();
                                    }

                                    // Robust Filename Extraction (Unquoted + RFC 2231) (2C)
                                    if let Some(f_idx) = line.find("filename*=") {
                                        let rem = &line[f_idx + 10..];
                                        if let Some(val) = rem.split("''").nth(1) {
                                            filename = Some(crate::http::request::percent_decode_path(
                                                val.trim_matches('"'),
                                            ));
                                        }
                                    } else if let Some(f_idx) = line.find("filename=") {
                                        let rem = &line[f_idx + 9..];
                                        let raw_f = rem
                                            .split(';')
                                            .next()
                                            .unwrap_or("")
                                            .trim()
                                            .trim_matches('"');
                                        filename = Some(raw_f.to_string());
                                    }
                                } else if line.to_lowercase().starts_with("content-type:") {
                                    part_content_type = line[13..].trim().to_string();
                                }
                            }

                            if !name.is_empty() {
                                if let Some(fname) = filename {
                                    form_data.files.entry(name).or_default().push(UploadedFile {
                                        filename: fname,
                                        content_type: part_content_type,
                                        data: final_data.to_vec(),
                                    });
                                } else if let Ok(val_str) = std::str::from_utf8(final_data) {
                                    form_data
                                        .fields
                                        .entry(name)
                                        .or_default()
                                        .push(UntrustedString::new(val_str.to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }

        form_data
    }

    pub fn parse_json_body<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        let content_type = self
            .headers
            .get("content-type")
            .and_then(|vals| vals.first().map(|v| v.as_str()))
            .ok_or_else(|| "Missing Content-Type header".to_string())?;

        if !content_type.starts_with("application/json") {
            return Err("Unsupported Media Type: Expected application/json".to_string());
        }

        if self.body.is_empty() {
            return Err("Empty request body".to_string());
        }

        serde_json::from_slice(&self.body)
            .map_err(|e| format!("JSON Malformed Payload Error: {}", e))
    }

    pub fn has_header(&self, key: &str) -> bool {
        self.headers.contains_key(&key.to_lowercase())
    }
}
