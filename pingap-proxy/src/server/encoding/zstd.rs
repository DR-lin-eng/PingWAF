//! Undo an origin Zstd representation without waiting for the whole body.
//! Both the frame history and the cumulative bytes are bounded.

use super::MAX_DECODE_BYTES;
use bytes::Bytes;
use pingap_core::{ModifyResponseBody, new_internal_error};
use pingora::proxy::Session;
use zstd::stream::raw::{DParameter, Decoder, Operation};

pub(super) const HANDLER: &str = "_upstream_zstd_decode_";

pub(super) struct ZstdDecoder {
    stream: Decoder<'static>,
    wire: usize,
    plain: usize,
    complete: bool,
}

fn invalid() -> pingora::BError {
    new_internal_error(502, "invalid or oversized origin Zstd stream")
}

impl ZstdDecoder {
    pub(super) fn new() -> pingora::Result<Self> {
        let mut stream = Decoder::new().map_err(|_| invalid())?;
        // HTTP Zstd permits at most an 8 MiB history window (RFC 9659).
        stream
            .set_parameter(DParameter::WindowLogMax(23))
            .map_err(|_| invalid())?;
        Ok(Self {
            stream,
            wire: 0,
            plain: 0,
            complete: false,
        })
    }

    fn decode(&mut self, mut data: &[u8], end: bool) -> pingora::Result<Bytes> {
        self.wire = self.wire.saturating_add(data.len());
        if self.wire > MAX_DECODE_BYTES {
            return Err(invalid());
        }

        let mut output = Vec::new();
        let mut chunk = [0; 16 * 1024];
        let mut drain = false;
        while !data.is_empty() || drain {
            if self.complete {
                // A representation may contain multiple concatenated frames.
                self.stream.reinit().map_err(|_| invalid())?;
                self.complete = false;
            }
            let step = self
                .stream
                .run_on_buffers(data, &mut chunk)
                .map_err(|_| invalid())?;
            if step.bytes_read == 0
                && step.bytes_written == 0
                && !data.is_empty()
            {
                return Err(invalid());
            }
            self.plain += step.bytes_written;
            if self.plain > MAX_DECODE_BYTES {
                return Err(invalid());
            }
            output.extend_from_slice(&chunk[..step.bytes_written]);
            data = &data[step.bytes_read..];
            self.complete = step.remaining == 0;
            drain = !self.complete && step.bytes_written == chunk.len();
        }
        if end && !self.complete {
            return Err(invalid());
        }
        Ok(output.into())
    }
}

impl ModifyResponseBody for ZstdDecoder {
    fn name(&self) -> &str {
        HANDLER
    }

    fn handle(
        &mut self,
        _session: &Session,
        body: &mut Option<Bytes>,
        end: bool,
    ) -> pingora::Result<()> {
        let wire = body.take();
        let decoded = self.decode(wire.as_deref().unwrap_or_default(), end)?;
        *body = Some(decoded);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn flush_is_delivered_before_eof_and_concatenated_frames_work() {
        let mut encoder =
            ::zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        encoder.write_all(b"first").unwrap();
        encoder.flush().unwrap();
        let first = std::mem::take(encoder.get_mut());
        let mut decoder = ZstdDecoder::new().unwrap();
        assert!(decoder.decode(&first[..2], false).unwrap().is_empty());
        assert_eq!(decoder.decode(&first[2..], false).unwrap(), "first");
        encoder.write_all(b"second").unwrap();
        let mut rest = encoder.finish().unwrap();
        rest.extend(::zstd::stream::encode_all(&b"third"[..], 1).unwrap());
        assert_eq!(decoder.decode(&rest, true).unwrap(), "secondthird");
    }

    #[test]
    fn invalid_truncated_and_excessive_frames_are_errors() {
        assert!(
            ZstdDecoder::new()
                .unwrap()
                .decode(b"not a frame", true)
                .is_err()
        );
        let good = ::zstd::stream::encode_all(&b"abc"[..], 1).unwrap();
        assert!(
            ZstdDecoder::new()
                .unwrap()
                .decode(&good[..good.len() - 1], true)
                .is_err()
        );
        let too_big =
            ::zstd::stream::encode_all(&vec![0; MAX_DECODE_BYTES + 1][..], 1)
                .unwrap();
        assert!(ZstdDecoder::new().unwrap().decode(&too_big, true).is_err());
        let mut oversized =
            ::zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        oversized.window_log(24).unwrap();
        oversized.write_all(b"window too large for HTTP").unwrap();
        let frame = oversized.finish().unwrap();
        assert!(ZstdDecoder::new().unwrap().decode(&frame, true).is_err());
        let mut over = ZstdDecoder::new().unwrap();
        over.wire = MAX_DECODE_BYTES;
        assert!(over.decode(&good, true).is_err());
    }
}
