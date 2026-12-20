//! Metadata for opt-in multipart rules. Work is restricted to the same
//! decompressed prefix and part count as form inspection. Never retain
//! the filename, an uploaded file's contents or the form field name.

use super::{url::multi_decode, MAX_MULTIPART_PARTS, MAX_SCAN_BODY_BYTES};

pub fn is_multipart(content_type: &str) -> bool {
    content_type.split(';').next().is_some_and(|mime| {
        mime.trim().eq_ignore_ascii_case("multipart/form-data")
    })
}

/// Split parameters outside double quotes. Semicolons are legal in names,
/// and an escaped quote must not terminate a quoted parameter.
fn parameters(mut raw: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || loop {
        if raw.is_empty() {
            return None;
        }
        let mut quoted = false;
        let mut escaped = false;
        let mut end = raw.len();
        for (i, b) in raw.bytes().enumerate() {
            if escaped {
                escaped = false;
            } else if quoted && b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = !quoted;
            } else if !quoted && b == b';' {
                end = i;
                break;
            }
        }
        let parameter = &raw[..end];
        raw = raw.get(end + 1..).unwrap_or_default();
        if let Some((name, value)) = parameter.split_once('=') {
            return Some((name.trim(), value.trim().trim_matches('"')));
        }
    })
}

fn extension(value: &str) -> Option<String> {
    let decoded = multi_decode(value, 3);
    let name = decoded.split('\0').next()?.rsplit(['/', '\\']).next()?;
    let (_, ext) = name.trim_end_matches([' ', '.']).rsplit_once('.')?;
    if ext.is_empty()
        || ext.len() > 32
        || !ext
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Consider only part headers following a delimiter line, never text in a
/// pasted form field or content in a file. Clients disagree on filename*
/// precedence, so any explicit filename on the part can match.
pub(crate) fn extensions(content_type: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if body.is_empty() || !is_multipart(content_type) {
        return out;
    }
    let Some((_, boundary)) = parameters(content_type)
        .find(|(key, _)| key.eq_ignore_ascii_case("boundary"))
    else {
        return out;
    };
    if boundary.is_empty()
        || boundary.len() > 70
        || boundary.contains(['\n', '\r'])
    {
        return out;
    }
    let mut in_headers = false;
    let mut parts = 0;
    let prefix =
        &body[..body.floor_char_boundary(MAX_SCAN_BODY_BYTES.min(body.len()))];
    for line in prefix.lines() {
        if let Some(suffix) = line
            .strip_prefix("--")
            .and_then(|s| s.strip_prefix(boundary))
        {
            match suffix.trim_end_matches([' ', '\t']) {
                "--" => break,
                "" => {
                    if parts == MAX_MULTIPART_PARTS {
                        break;
                    }
                    parts += 1;
                    in_headers = true;
                    continue;
                },
                _ => {},
            }
        }
        if !in_headers {
            continue;
        }
        if line.is_empty() {
            in_headers = false;
            continue;
        }
        let Some((header, disposition)) = line.split_once(':') else {
            continue;
        };
        if !header.trim().eq_ignore_ascii_case("content-disposition")
            || !disposition.split(';').next().is_some_and(|kind| {
                kind.trim().eq_ignore_ascii_case("form-data")
            })
        {
            continue;
        }
        for (key, value) in parameters(disposition) {
            if key.eq_ignore_ascii_case("filename")
                || key.eq_ignore_ascii_case("filename*")
            {
                if let Some(ext) = extension(value) {
                    out.push(ext);
                    if out.len() >= MAX_MULTIPART_PARTS * 2 {
                        return out;
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const MIME: &str = r#"Multipart/Form-Data; boundary="AbC""#;
    #[test]
    fn only_real_file_parts_contribute_extensions() {
        let body=concat!(
            "--AbC\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n",
            "Content-Disposition: form-data; filename=\"in-text.php\"\r\n",
            "--AbC\r\ncontent-DISPOSITION: form-data; NAME=\"a;b\"; filename = \"a;b.PnG\"\r\n\r\n",
            "file data --AbC\r\nContent-Disposition: form-data; filename=\"in-file.php\"\r\n",
            "--AbC\r\nContent-Disposition: form-data; filename*=UTF-8''test%252eJSP\r\n\r\n",
            "sample\r\n--AbC--\r\n",
            "--AbC\r\nContent-Disposition: form-data; filename=\"after-close.php\"\r\n",
        );
        assert_eq!(extensions(MIME, body), ["png", "jsp"]);
        assert!(extensions("text/plain; boundary=AbC", body).is_empty());
        assert!(
            extensions("multipart/form-data; boundary=abc", body).is_empty()
        );
    }
    #[test]
    fn last_extension_only_and_names_are_not_retained() {
        for (raw, expected) in [
            ("图像.jpg.PHp. ", "php"),
            ("a.php.txt", "txt"),
            (r"C:\fakepath\readme.TXT", "txt"),
            ("name%2eJsP", "jsp"),
            ("sample.php%00.jpg", "php"),
            (".htaccess", "htaccess"),
        ] {
            assert_eq!(extension(raw).as_deref(), Some(expected));
        }
        assert!(extension("folder.php/name").is_none());
        assert!(extension("name").is_none());
    }
    #[test]
    fn files_past_the_form_budget_are_not_materialized() {
        let part =
            "--AbC\nContent-Disposition: form-data; filename=f.jpg\n\nsample\n";
        assert_eq!(
            extensions(MIME, &part.repeat(1000)).len(),
            MAX_MULTIPART_PARTS
        );
        let after = format!("{}\n{part}", "z".repeat(MAX_SCAN_BODY_BYTES));
        assert!(extensions(MIME, &after).is_empty());
    }
}
