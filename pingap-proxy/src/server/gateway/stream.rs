//! One Zstd frame per response. Flush every non-empty piece immediately,
//! including an SSE comment or a partial line. Never parse model content.

use bytes::Bytes;
use pingap_core::{CompressionStat, Ctx, new_internal_error};
use std::io::Write;
use std::time::Instant;
use zstd::stream::write::Encoder;

const KEY: &str = "pingwaf.llm.zstd";
type Stream = Encoder<'static, Vec<u8>>;

pub(super) fn install(ctx: &mut Ctx) -> pingora::Result<()> {
    let mut encoder = Encoder::new(Vec::new(), 1)
        .map_err(|_| new_internal_error(500, "cannot start Zstd stream"))?;
    // Bound per-stream history to 128 KiB even on long-lived connections.
    encoder
        .window_log(17)
        .map_err(|_| new_internal_error(500, "invalid Zstd stream settings"))?;
    let features = ctx.features.get_or_insert_default();
    features
        .plugin_state
        .get_or_insert_default()
        .insert(KEY, Box::new(encoder));
    features.compression_stat = Some(CompressionStat {
        algorithm: "zstd".into(),
        ..Default::default()
    });
    Ok(())
}

pub(in crate::server) fn encode_chunk(
    ctx: &mut Ctx,
    body: &mut Option<Bytes>,
    end: bool,
) -> pingora::Result<()> {
    let Some(features) = ctx.features.as_mut() else {
        return Ok(());
    };
    let Some(state) = features.plugin_state.as_mut() else {
        return Ok(());
    };
    let Some(encoder) =
        state.get_mut(KEY).and_then(|s| s.downcast_mut::<Stream>())
    else {
        return Ok(());
    };
    let input = body.as_deref().unwrap_or_default();
    if !end && input.is_empty() {
        return Ok(());
    }
    let start = Instant::now();
    // Once the encoding header has been sent, a failed stream must abort.
    // It can never switch back to plaintext mid-frame.
    encoder
        .write_all(input)
        .and_then(|()| {
            if end {
                encoder.do_finish()
            } else {
                encoder.flush()
            }
        })
        .map_err(|_| new_internal_error(502, "failed to encode Zstd stream"))?;
    let output = std::mem::take(encoder.get_mut());
    if let Some(stat) = &mut features.compression_stat {
        stat.in_bytes += input.len();
        stat.out_bytes += output.len();
        stat.duration += start.elapsed();
    }
    *body = Some(output.into());
    if end {
        state.remove(KEY);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zstd::stream::raw::{Decoder, Operation};

    #[test]
    fn every_piece_decodes_before_the_next_one_and_eof_finishes_one_frame() {
        let mut ctx = Ctx::default();
        install(&mut ctx).unwrap();
        let mut reader = Decoder::new().unwrap();
        let mut decoded = [0; 128];
        let mut sent = 0;
        for bytes in [b":\n\n".as_slice(), b"data: {", b"\"value\":1}\n\n"] {
            let mut body = Some(Bytes::copy_from_slice(bytes));
            encode_chunk(&mut ctx, &mut body, false).unwrap();
            let output = body.unwrap();
            let result = reader.run_on_buffers(&output, &mut decoded).unwrap();
            assert_eq!(result.bytes_read, output.len());
            assert_eq!(&decoded[..result.bytes_written], bytes);
            assert_ne!(result.remaining, 0);
            sent += bytes.len();
        }
        let mut last = None;
        encode_chunk(&mut ctx, &mut last, true).unwrap();
        let result =
            reader.run_on_buffers(&last.unwrap(), &mut decoded).unwrap();
        assert_eq!(result.remaining, 0);
        assert_eq!(result.bytes_written, 0);
        let stats = ctx
            .features
            .as_ref()
            .unwrap()
            .compression_stat
            .as_ref()
            .unwrap();
        assert_eq!(stats.in_bytes, sent);
        assert!(stats.out_bytes > 0);
        let mut after = None;
        encode_chunk(&mut ctx, &mut after, true).unwrap();
        assert!(after.is_none());
    }
}
