//! Decode request content codings only for the WAF's inspection copy.
//! The wire body is never replaced and LLM routes do not enter this module.

use super::{decompression_cap, PrefixReason, MAX_DECOMPRESSED_BODY};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use std::io::Read;

pub(super) struct Decoded {
    pub bytes: Vec<u8>,
    pub limit: Option<PrefixReason>,
    pub incomplete: bool,
}

fn read<R: Read>(reader: R, input: usize, cap: usize) -> Option<Decoded> {
    let initial = input.saturating_mul(4).clamp(4096, 64 * 1024).min(cap);
    let mut bytes = Vec::with_capacity(initial);
    let incomplete = reader.take(cap as u64).read_to_end(&mut bytes).is_err();
    if incomplete && bytes.is_empty() {
        return None;
    }
    let limit =
        (bytes.len() >= cap).then_some(if cap < MAX_DECOMPRESSED_BODY {
            PrefixReason::ExpansionRatio
        } else {
            PrefixReason::DecompressedCap
        });
    Some(Decoded {
        bytes,
        limit,
        incomplete,
    })
}

fn layer(name: &str, bytes: &[u8], wire_limit: usize) -> Option<Decoded> {
    let cap = wire_limit.min(decompression_cap(bytes.len()));
    match name {
        "gzip" | "x-gzip" => read(MultiGzDecoder::new(bytes), bytes.len(), cap),
        "deflate" => read(ZlibDecoder::new(bytes), bytes.len(), cap)
            .or_else(|| read(DeflateDecoder::new(bytes), bytes.len(), cap)),
        "zstd" => {
            let mut decoder =
                zstd::stream::read::Decoder::with_buffer(bytes).ok()?;
            decoder.window_log_max(23).ok()?;
            read(decoder, bytes.len(), cap)
        },
        _ => None,
    }
}

/// Collect at most four layers across all Content-Encoding lines. Decode
/// last-applied first, bounding each intermediate by the wire budget too.
pub(super) fn decode(
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Option<Decoded>, String> {
    let mut names = [""; 4];
    let mut count = 0;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        for token in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if token.eq_ignore_ascii_case("identity") {
                continue;
            }
            if count == names.len() {
                return Err("too-many-content-encodings".into());
            }
            names[count] = match token.to_ascii_lowercase().as_str() {
                "gzip" | "x-gzip" => "gzip",
                "deflate" => "deflate",
                "zstd" => "zstd",
                _ => {
                    return Err(format!("unsupported-content-encoding:{token}"))
                },
            };
            count += 1;
        }
    }
    let mut current: Option<Decoded> = None;
    for name in names[..count].iter().rev() {
        let input = current.as_ref().map_or(body, |data| data.bytes.as_slice());
        let mut next = layer(name, input, decompression_cap(body.len()))
            .ok_or_else(|| format!("invalid-content-encoding:{name}"))?;
        if let Some(previous) = current {
            next.incomplete |= previous.incomplete;
            next.limit = previous.limit.or(next.limit);
        }
        current = Some(next);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_an_infinite_reader_stops_at_the_budget() {
        let out =
            read(std::io::repeat(b'A'), 1024, decompression_cap(1024)).unwrap();
        assert_eq!(out.bytes.len(), 100 * 1024);
        assert_eq!(out.limit, Some(PrefixReason::ExpansionRatio));
    }
}
