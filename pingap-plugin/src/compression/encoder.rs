//! Streaming encoders used for the upstream cache variant and Brotli
//! downstream responses. A flush alone does not terminate a Brotli stream.

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use pingap_core::encoding::Coding;
use pingap_core::{
    CompressionStat, Ctx, ModifyResponseBody, ResponseBodyPluginResult,
    new_internal_error,
};
use pingora::http::ResponseHeader;
use pingora::protocols::http::compression::Encode;
use pingora::proxy::Session;
use std::{io::Write, time::Instant};

pub(super) enum Compressor {
    Brotli(Option<Box<brotli::CompressorWriter<Vec<u8>>>>),
    Native(Box<dyn Encode + Send + Sync>),
}

impl Compressor {
    pub(super) fn new(coding: Coding, level: u32) -> pingora::Result<Self> {
        if coding == Coding::Brotli {
            return Ok(Self::Brotli(Some(Box::new(
                brotli::CompressorWriter::new(Vec::new(), 4096, level, 19),
            ))));
        }
        coding
            .algorithm()
            .compressor(level)
            .map(Self::Native)
            .ok_or_else(|| {
                new_internal_error(500, "response compressor unavailable")
            })
    }

    fn encode(&mut self, input: &[u8], end: bool) -> pingora::Result<Bytes> {
        match self {
            Self::Native(encoder) => encoder.encode(input, end),
            Self::Brotli(slot) => {
                let writer = slot.as_mut().ok_or_else(|| {
                    new_internal_error(500, "Brotli stream already closed")
                })?;
                writer
                    .write_all(input)
                    .map_err(|e| new_internal_error(500, e))?;
                if end {
                    let writer = slot.take().expect("writer checked above");
                    return writer
                        .finish()
                        .map(Bytes::from)
                        .map_err(|e| new_internal_error(500, e));
                }
                Ok(std::mem::take(writer.get_mut()).into())
            },
        }
    }
}

impl ModifyResponseBody for Compressor {
    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<Bytes>,
        end: bool,
    ) -> pingora::Result<()> {
        *body = Some(self.encode(body.as_deref().unwrap_or_default(), end)?);
        Ok(())
    }
    fn name(&self) -> &str {
        "compression"
    }
}

pub(super) fn apply(
    key: &str,
    session: &Session,
    ctx: &mut Ctx,
    body: &mut Option<Bytes>,
    end: bool,
) -> pingora::Result<ResponseBodyPluginResult> {
    let Some(handler) = ctx.get_modify_body_handler(key) else {
        return Ok(ResponseBodyPluginResult::Unchanged);
    };
    let started = Instant::now();
    let before = body.as_deref().map_or(0, <[u8]>::len);
    handler.handle(session, body, end)?;
    if key == super::DOWNSTREAM_BR {
        let stat = ctx
            .features
            .get_or_insert_default()
            .compression_stat
            .get_or_insert_with(|| CompressionStat {
                algorithm: "brotli".into(),
                ..Default::default()
            });
        stat.in_bytes += before;
        stat.out_bytes += body.as_deref().map_or(0, <[u8]>::len);
        stat.duration += started.elapsed();
    }
    Ok(if end {
        ResponseBodyPluginResult::FullyReplaced
    } else {
        ResponseBodyPluginResult::PartialReplaced
    })
}

/// Follow the downstream module's size and MIME restrictions.
pub(super) fn brotli_eligible(response: &ResponseHeader) -> bool {
    if response
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|len| len < 20)
    {
        return false;
    }
    let Some(mime) = response
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    !mime.contains("zip")
        && [
            "text/",
            "application/",
            "font/",
            "image/x-icon",
            "image/svg+xml",
            "image/nd.microsoft.icon",
            "binary/octet-stream",
        ]
        .iter()
        .any(|prefix| mime.starts_with(prefix))
}

pub fn encode_asset(data: &[u8], coding: Coding) -> Option<Bytes> {
    let level = match coding {
        Coding::Zstd => 3,
        Coding::Brotli => 5,
        Coding::Gzip => 9,
    };
    Compressor::new(coding, level).ok()?.encode(data, true).ok()
}
