// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use super::frame::{
    DownlinkFrame, DownlinkFrameError, RELIABLE_DOWNLINK_FRAME_HEADER_SIZE,
    RELIABLE_DOWNLINK_PREFACE, decode_header,
};

#[derive(Debug)]
enum DecoderState {
    Preface {
        matched: usize,
    },
    Header {
        bytes: [u8; RELIABLE_DOWNLINK_FRAME_HEADER_SIZE],
        used: usize,
    },
    Payload {
        kind: super::DownlinkFrameType,
        value: u64,
        bytes: Vec<u8>,
        expected: usize,
    },
    Failed,
}

/// Incremental, bounded decoder for one reliable-downlink HTTP response body.
///
/// A fresh decoder is required for every physical response body because each
/// body starts with its own protocol preface.
#[derive(Debug)]
pub struct DownlinkFrameDecoder {
    state: DecoderState,
}

impl DownlinkFrameDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: DecoderState::Preface { matched: 0 },
        }
    }

    /// Consumes as much of `input` as needed to produce at most one frame.
    ///
    /// Callers must advance by [`DownlinkDecodeProgress::consumed`] and call
    /// again while input remains. A zero-length input is always a no-op.
    ///
    /// # Errors
    ///
    /// Returns a frame error for malformed input or allocation failure. Once
    /// any error is returned, the decoder is poisoned and every later call
    /// returns [`DownlinkDecodeError::Poisoned`].
    pub fn push(&mut self, input: &[u8]) -> Result<DownlinkDecodeProgress, DownlinkDecodeError> {
        if matches!(self.state, DecoderState::Failed) {
            return Err(DownlinkDecodeError::Poisoned);
        }
        if input.is_empty() {
            return Ok(DownlinkDecodeProgress::pending(0));
        }

        let mut consumed = 0usize;
        loop {
            match &mut self.state {
                DecoderState::Preface { matched } => {
                    let needed = RELIABLE_DOWNLINK_PREFACE.len() - *matched;
                    let copied = needed.min(input.len() - consumed);
                    let Some((expected, actual)) = RELIABLE_DOWNLINK_PREFACE
                        .get(*matched..*matched + copied)
                        .zip(input.get(consumed..consumed + copied))
                    else {
                        return self.fail(DownlinkFrameError::InvalidPreface);
                    };
                    if actual != expected {
                        return self.fail(DownlinkFrameError::InvalidPreface);
                    }
                    *matched += copied;
                    consumed += copied;
                    if *matched == RELIABLE_DOWNLINK_PREFACE.len() {
                        self.state = DecoderState::new_header();
                    }
                }
                DecoderState::Header { bytes, used } => {
                    let copied =
                        (RELIABLE_DOWNLINK_FRAME_HEADER_SIZE - *used).min(input.len() - consumed);
                    if let (Some(dst), Some(src)) = (
                        bytes.get_mut(*used..*used + copied),
                        input.get(consumed..consumed + copied),
                    ) {
                        dst.copy_from_slice(src);
                    } else {
                        return self.fail(DownlinkFrameError::UnexpectedEof {
                            needed: RELIABLE_DOWNLINK_FRAME_HEADER_SIZE,
                            available: input.len(),
                        });
                    }
                    *used += copied;
                    consumed += copied;
                    if *used == RELIABLE_DOWNLINK_FRAME_HEADER_SIZE {
                        let header = match decode_header(bytes) {
                            Ok(header) => header,
                            Err(error) => return self.fail(error),
                        };
                        if header.payload_len == 0 {
                            let frame =
                                match DownlinkFrame::new(header.kind, header.value, Vec::new()) {
                                    Ok(frame) => frame,
                                    Err(error) => return self.fail(error),
                                };
                            self.state = DecoderState::new_header();
                            return Ok(DownlinkDecodeProgress::complete(consumed, frame));
                        }
                        let mut payload = Vec::new();
                        if payload.try_reserve_exact(header.payload_len).is_err() {
                            return self.fail(DownlinkFrameError::AllocationFailed);
                        }
                        self.state = DecoderState::Payload {
                            kind: header.kind,
                            value: header.value,
                            bytes: payload,
                            expected: header.payload_len,
                        };
                    }
                }
                DecoderState::Payload {
                    kind,
                    value,
                    bytes,
                    expected,
                } => {
                    let needed = *expected;
                    let copied = (needed - bytes.len()).min(input.len() - consumed);
                    let Some(chunk) = input.get(consumed..consumed + copied) else {
                        return self.fail(DownlinkFrameError::UnexpectedEof {
                            needed,
                            available: input.len(),
                        });
                    };
                    bytes.extend_from_slice(chunk);
                    consumed += copied;
                    if bytes.len() == *expected {
                        let frame = match DownlinkFrame::new(*kind, *value, std::mem::take(bytes)) {
                            Ok(frame) => frame,
                            Err(error) => return self.fail(error),
                        };
                        self.state = DecoderState::new_header();
                        return Ok(DownlinkDecodeProgress::complete(consumed, frame));
                    }
                }
                DecoderState::Failed => return Err(DownlinkDecodeError::Poisoned),
            }

            if consumed == input.len() {
                return Ok(DownlinkDecodeProgress::pending(consumed));
            }
        }
    }

    fn fail<T>(&mut self, error: DownlinkFrameError) -> Result<T, DownlinkDecodeError> {
        self.state = DecoderState::Failed;
        Err(DownlinkDecodeError::Frame(error))
    }
}

impl Default for DownlinkFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DecoderState {
    const fn new_header() -> Self {
        Self::Header {
            bytes: [0u8; RELIABLE_DOWNLINK_FRAME_HEADER_SIZE],
            used: 0,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct DownlinkDecodeProgress {
    consumed: usize,
    frame: Option<DownlinkFrame>,
}

impl DownlinkDecodeProgress {
    const fn pending(consumed: usize) -> Self {
        Self {
            consumed,
            frame: None,
        }
    }

    const fn complete(consumed: usize, frame: DownlinkFrame) -> Self {
        Self {
            consumed,
            frame: Some(frame),
        }
    }

    #[must_use]
    pub const fn consumed(&self) -> usize {
        self.consumed
    }

    #[must_use]
    pub fn frame(&self) -> Option<&DownlinkFrame> {
        self.frame.as_ref()
    }

    #[must_use]
    pub fn into_frame(self) -> Option<DownlinkFrame> {
        self.frame
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownlinkDecodeError {
    Frame(DownlinkFrameError),
    Poisoned,
}

impl fmt::Display for DownlinkDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(formatter, "reliable-downlink decode failed: {error}"),
            Self::Poisoned => formatter.write_str("reliable-downlink decoder is poisoned"),
        }
    }
}

impl std::error::Error for DownlinkDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Poisoned => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::downlink::{DownlinkFrameType, RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD};

    fn body(frames: &[DownlinkFrame]) -> Vec<u8> {
        let mut encoded = RELIABLE_DOWNLINK_PREFACE.to_vec();
        for frame in frames {
            encoded.extend_from_slice(&frame.encode().unwrap());
        }
        encoded
    }

    fn decode_with_chunks(encoded: &[u8], chunks: &[usize]) -> Vec<DownlinkFrame> {
        let mut decoder = DownlinkFrameDecoder::new();
        let mut frames = Vec::new();
        let mut offset = 0usize;
        let mut chunk_index = 0usize;
        while offset < encoded.len() {
            let requested = chunks[chunk_index % chunks.len()].max(1);
            let end = offset.saturating_add(requested).min(encoded.len());
            let mut local = offset;
            while local < end {
                let progress = decoder.push(&encoded[local..end]).unwrap();
                assert!(progress.consumed() > 0);
                local += progress.consumed();
                if let Some(frame) = progress.into_frame() {
                    frames.push(frame);
                }
            }
            offset = end;
            chunk_index += 1;
        }
        frames
    }

    #[test]
    fn every_single_split_position_preserves_frames() {
        let frames = vec![
            DownlinkFrame::new(DownlinkFrameType::Hello, 11, Vec::new()).unwrap(),
            DownlinkFrame::new(DownlinkFrameType::Data, 0, b"payload".to_vec()).unwrap(),
            DownlinkFrame::new(DownlinkFrameType::Ping, 7, Vec::new()).unwrap(),
            DownlinkFrame::new(DownlinkFrameType::Pad, 0, vec![1, 2, 3]).unwrap(),
        ];
        let encoded = body(&frames);
        for split in 1..encoded.len() {
            assert_eq!(decode_with_chunks(&encoded, &[split, 1]), frames);
        }
    }

    #[test]
    fn deterministic_chunk_patterns_preserve_frame_boundaries() {
        let frames = vec![
            DownlinkFrame::new(DownlinkFrameType::Hello, 5, Vec::new()).unwrap(),
            DownlinkFrame::new(DownlinkFrameType::Data, 0, vec![0x5a; 4097]).unwrap(),
            DownlinkFrame::new(DownlinkFrameType::Close, 4097, Vec::new()).unwrap(),
        ];
        let encoded = body(&frames);
        for pattern in [
            vec![1],
            vec![2, 3, 5, 7, 11],
            vec![8, 4096, 13],
            vec![encoded.len()],
        ] {
            assert_eq!(decode_with_chunks(&encoded, &pattern), frames);
        }
    }

    #[test]
    fn malformed_input_poisoning_is_irreversible() {
        let mut decoder = DownlinkFrameDecoder::new();
        let mut wrong = RELIABLE_DOWNLINK_PREFACE;
        wrong[4] ^= 1;
        assert!(matches!(
            decoder.push(&wrong),
            Err(DownlinkDecodeError::Frame(
                DownlinkFrameError::InvalidPreface
            ))
        ));
        assert_eq!(
            decoder.push(&RELIABLE_DOWNLINK_PREFACE).unwrap_err(),
            DownlinkDecodeError::Poisoned
        );
    }

    #[test]
    fn maximum_payload_never_requires_an_unbounded_input_buffer() {
        let frame = DownlinkFrame::new(
            DownlinkFrameType::Data,
            0,
            vec![0xa5; RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD],
        )
        .unwrap();
        let frames = vec![frame];
        let encoded = body(&frames);
        assert_eq!(decode_with_chunks(&encoded, &[3, 8191, 17]), frames);
    }
}
