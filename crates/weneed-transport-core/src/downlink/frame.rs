// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

pub const RELIABLE_DOWNLINK_PREFACE: [u8; 9] = *b"XHTTP-RD\x01";
pub(super) const RELIABLE_DOWNLINK_FRAME_HEADER_SIZE: usize = 16;
pub const RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD: usize = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DownlinkFrameType {
    Hello = 1,
    Data = 2,
    Ping = 3,
    Pong = 4,
    Close = 5,
    Reset = 6,
    Pad = 7,
}

impl TryFrom<u8> for DownlinkFrameType {
    type Error = DownlinkFrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Data),
            3 => Ok(Self::Ping),
            4 => Ok(Self::Pong),
            5 => Ok(Self::Close),
            6 => Ok(Self::Reset),
            7 => Ok(Self::Pad),
            _ => Err(DownlinkFrameError::UnknownType(value)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownlinkFrame {
    kind: DownlinkFrameType,
    value: u64,
    payload: Vec<u8>,
}

impl DownlinkFrame {
    /// Validates and owns one reliable-downlink frame.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload exceeds the protocol limit or a
    /// control frame carries a payload.
    pub fn new(
        kind: DownlinkFrameType,
        value: u64,
        payload: Vec<u8>,
    ) -> Result<Self, DownlinkFrameError> {
        validate_frame(kind, payload.len())?;
        Ok(Self {
            kind,
            value,
            payload,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> DownlinkFrameType {
        self.kind
    }

    #[must_use]
    pub const fn value(&self) -> u64 {
        self.value
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    #[must_use]
    pub fn into_parts(self) -> (DownlinkFrameType, u64, Vec<u8>) {
        (self.kind, self.value, self.payload)
    }

    /// Encodes the exact legacy Xray 16-byte header followed by payload bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the in-memory frame violates the protocol bounds
    /// or if the output allocation cannot be reserved.
    pub fn encode(&self) -> Result<Vec<u8>, DownlinkFrameError> {
        validate_frame(self.kind, self.payload.len())?;
        let encoded_len = RELIABLE_DOWNLINK_FRAME_HEADER_SIZE
            .checked_add(self.payload.len())
            .ok_or(DownlinkFrameError::AllocationFailed)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(encoded_len)
            .map_err(|_| DownlinkFrameError::AllocationFailed)?;
        let len_bytes = u32::try_from(self.payload.len())
            .map_err(|_| DownlinkFrameError::PayloadTooLarge(self.payload.len()))?
            .to_be_bytes();
        let val_bytes = self.value.to_be_bytes();
        output.extend_from_slice(&[
            self.kind as u8,
            0,
            0,
            0,
            len_bytes[0],
            len_bytes[1],
            len_bytes[2],
            len_bytes[3],
            val_bytes[0],
            val_bytes[1],
            val_bytes[2],
            val_bytes[3],
            val_bytes[4],
            val_bytes[5],
            val_bytes[6],
            val_bytes[7],
        ]);
        output.extend_from_slice(&self.payload);
        Ok(output)
    }
}

/// Decodes one complete frame from the start of `input` and returns bytes used.
///
/// # Errors
///
/// Returns an error for a truncated or malformed header, an unknown frame
/// type, a payload that violates the frame-type contract, an oversized frame,
/// or a payload allocation failure.
pub fn decode_frame(input: &[u8]) -> Result<(DownlinkFrame, usize), DownlinkFrameError> {
    let Some((header_bytes, rest)) = input.split_first_chunk::<RELIABLE_DOWNLINK_FRAME_HEADER_SIZE>()
    else {
        return Err(DownlinkFrameError::UnexpectedEof {
            needed: RELIABLE_DOWNLINK_FRAME_HEADER_SIZE,
            available: input.len(),
        });
    };
    let header = decode_header(header_bytes)?;
    let frame_len = RELIABLE_DOWNLINK_FRAME_HEADER_SIZE
        .checked_add(header.payload_len)
        .ok_or(DownlinkFrameError::PayloadTooLarge(header.payload_len))?;
    let Some(payload_slice) = rest.get(..header.payload_len) else {
        return Err(DownlinkFrameError::UnexpectedEof {
            needed: frame_len,
            available: input.len(),
        });
    };
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(header.payload_len)
        .map_err(|_| DownlinkFrameError::AllocationFailed)?;
    payload.extend_from_slice(payload_slice);
    Ok((
        DownlinkFrame::new(header.kind, header.value, payload)?,
        frame_len,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DownlinkFrameHeader {
    pub(crate) kind: DownlinkFrameType,
    pub(crate) value: u64,
    pub(crate) payload_len: usize,
}

pub(crate) fn decode_header(
    input: &[u8; RELIABLE_DOWNLINK_FRAME_HEADER_SIZE],
) -> Result<DownlinkFrameHeader, DownlinkFrameError> {
    let kind = DownlinkFrameType::try_from(input[0])?;
    if input[1] != 0 {
        return Err(DownlinkFrameError::InvalidFlags(input[1]));
    }
    if input[2] != 0 || input[3] != 0 {
        return Err(DownlinkFrameError::InvalidReservedBytes([
            input[2], input[3],
        ]));
    }
    let payload_len = usize::try_from(u32::from_be_bytes([input[4], input[5], input[6], input[7]]))
        .map_err(|_| DownlinkFrameError::PayloadTooLarge(usize::MAX))?;
    validate_frame(kind, payload_len)?;
    let value = u64::from_be_bytes([
        input[8], input[9], input[10], input[11], input[12], input[13], input[14], input[15],
    ]);
    Ok(DownlinkFrameHeader {
        kind,
        value,
        payload_len,
    })
}

/// Validates the complete reliable-downlink version-1 preface at `input`.
///
/// # Errors
///
/// Returns [`DownlinkFrameError::UnexpectedEof`] when the preface is incomplete
/// and [`DownlinkFrameError::InvalidPreface`] when its bytes do not match.
pub fn validate_preface(input: &[u8]) -> Result<(), DownlinkFrameError> {
    let Some(prefix) = input.get(..RELIABLE_DOWNLINK_PREFACE.len()) else {
        return Err(DownlinkFrameError::UnexpectedEof {
            needed: RELIABLE_DOWNLINK_PREFACE.len(),
            available: input.len(),
        });
    };
    if prefix != RELIABLE_DOWNLINK_PREFACE {
        return Err(DownlinkFrameError::InvalidPreface);
    }
    Ok(())
}

fn validate_frame(kind: DownlinkFrameType, payload_len: usize) -> Result<(), DownlinkFrameError> {
    if payload_len > RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD {
        return Err(DownlinkFrameError::PayloadTooLarge(payload_len));
    }
    if matches!(
        kind,
        DownlinkFrameType::Hello
            | DownlinkFrameType::Ping
            | DownlinkFrameType::Pong
            | DownlinkFrameType::Close
            | DownlinkFrameType::Reset
    ) && payload_len != 0
    {
        return Err(DownlinkFrameError::ControlPayload {
            kind,
            length: payload_len,
        });
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownlinkFrameError {
    UnexpectedEof {
        needed: usize,
        available: usize,
    },
    InvalidPreface,
    UnknownType(u8),
    InvalidFlags(u8),
    InvalidReservedBytes([u8; 2]),
    PayloadTooLarge(usize),
    ControlPayload {
        kind: DownlinkFrameType,
        length: usize,
    },
    AllocationFailed,
}

impl fmt::Display for DownlinkFrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { needed, available } => {
                write!(
                    formatter,
                    "downlink frame needs {needed} bytes; only {available} available"
                )
            }
            Self::InvalidPreface => formatter.write_str("invalid reliable-downlink preface"),
            Self::UnknownType(kind) => write!(formatter, "unknown downlink frame type {kind}"),
            Self::InvalidFlags(flags) => write!(formatter, "invalid downlink flags {flags}"),
            Self::InvalidReservedBytes(bytes) => {
                write!(formatter, "invalid downlink reserved bytes {bytes:02x?}")
            }
            Self::PayloadTooLarge(length) => {
                write!(formatter, "downlink frame payload is too large: {length}")
            }
            Self::ControlPayload { kind, length } => {
                write!(
                    formatter,
                    "downlink control frame {kind:?} has {length} payload bytes"
                )
            }
            Self::AllocationFailed => formatter.write_str("downlink frame allocation failed"),
        }
    }
}

impl std::error::Error for DownlinkFrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_header(kind: DownlinkFrameType, value: u64, payload_len: u32) -> [u8; 16] {
        let mut header = [0u8; 16];
        header[0] = kind as u8;
        header[4..8].copy_from_slice(&payload_len.to_be_bytes());
        header[8..16].copy_from_slice(&value.to_be_bytes());
        header
    }

    #[test]
    fn preface_is_exact_and_rejects_prefixes_or_wrong_versions() {
        assert_eq!(&RELIABLE_DOWNLINK_PREFACE, b"XHTTP-RD\x01");
        validate_preface(&RELIABLE_DOWNLINK_PREFACE).unwrap();
        for length in 0..RELIABLE_DOWNLINK_PREFACE.len() {
            assert!(matches!(
                validate_preface(&RELIABLE_DOWNLINK_PREFACE[..length]),
                Err(DownlinkFrameError::UnexpectedEof { .. })
            ));
        }
        let mut wrong = RELIABLE_DOWNLINK_PREFACE;
        wrong[8] = 2;
        assert_eq!(
            validate_preface(&wrong).unwrap_err(),
            DownlinkFrameError::InvalidPreface
        );
    }

    #[test]
    fn all_frame_types_match_the_v9d_header_layout() {
        let kinds = [
            DownlinkFrameType::Hello,
            DownlinkFrameType::Data,
            DownlinkFrameType::Ping,
            DownlinkFrameType::Pong,
            DownlinkFrameType::Close,
            DownlinkFrameType::Reset,
            DownlinkFrameType::Pad,
        ];
        for kind in kinds {
            let payload = if matches!(kind, DownlinkFrameType::Data | DownlinkFrameType::Pad) {
                b"payload".to_vec()
            } else {
                Vec::new()
            };
            let frame = DownlinkFrame::new(kind, 0x0102_0304_0506_0708, payload.clone()).unwrap();
            let encoded = frame.encode().unwrap();
            assert_eq!(
                &encoded[..16],
                &expected_header(
                    kind,
                    0x0102_0304_0506_0708,
                    u32::try_from(payload.len()).unwrap()
                )
            );
            assert_eq!(&encoded[16..], payload);
            let (decoded, used) = decode_frame(&encoded).unwrap();
            assert_eq!(used, encoded.len());
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn decoder_consumes_only_one_concatenated_frame() {
        let first = DownlinkFrame::new(DownlinkFrameType::Data, 7, b"one".to_vec())
            .unwrap()
            .encode()
            .unwrap();
        let second = DownlinkFrame::new(DownlinkFrameType::Ping, 8, Vec::new())
            .unwrap()
            .encode()
            .unwrap();
        let joined = [first.as_slice(), second.as_slice()].concat();
        let (decoded, used) = decode_frame(&joined).unwrap();
        assert_eq!(decoded.payload(), b"one");
        assert_eq!(used, first.len());
        assert_eq!(
            decode_frame(&joined[used..]).unwrap().0.kind(),
            DownlinkFrameType::Ping
        );
    }

    #[test]
    fn every_truncated_frame_fails_without_partial_output() {
        let encoded = DownlinkFrame::new(DownlinkFrameType::Data, 9, b"fragmented".to_vec())
            .unwrap()
            .encode()
            .unwrap();
        for length in 0..encoded.len() {
            assert!(matches!(
                decode_frame(&encoded[..length]),
                Err(DownlinkFrameError::UnexpectedEof { .. })
            ));
        }
    }

    #[test]
    fn malformed_headers_and_control_payloads_are_rejected() {
        let mut header = expected_header(DownlinkFrameType::Data, 0, 0);
        header[0] = 255;
        assert_eq!(
            decode_frame(&header).unwrap_err(),
            DownlinkFrameError::UnknownType(255)
        );

        let mut header = expected_header(DownlinkFrameType::Data, 0, 0);
        header[1] = 1;
        assert_eq!(
            decode_frame(&header).unwrap_err(),
            DownlinkFrameError::InvalidFlags(1)
        );

        let mut header = expected_header(DownlinkFrameType::Data, 0, 0);
        header[2] = 1;
        assert_eq!(
            decode_frame(&header).unwrap_err(),
            DownlinkFrameError::InvalidReservedBytes([1, 0])
        );

        assert!(matches!(
            DownlinkFrame::new(DownlinkFrameType::Hello, 0, vec![1]),
            Err(DownlinkFrameError::ControlPayload { .. })
        ));
        let mut control = expected_header(DownlinkFrameType::Close, 0, 1).to_vec();
        control.push(0);
        assert!(matches!(
            decode_frame(&control),
            Err(DownlinkFrameError::ControlPayload { .. })
        ));
    }

    #[test]
    fn maximum_payload_is_accepted_and_one_byte_more_is_rejected() {
        let maximum = vec![0x5a; RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD];
        let frame = DownlinkFrame::new(DownlinkFrameType::Data, 0, maximum).unwrap();
        let encoded = frame.encode().unwrap();
        assert_eq!(decode_frame(&encoded).unwrap().1, encoded.len());
        assert_eq!(
            DownlinkFrame::new(
                DownlinkFrameType::Data,
                0,
                vec![0; RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD + 1],
            )
            .unwrap_err(),
            DownlinkFrameError::PayloadTooLarge(RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD + 1)
        );
    }
}
