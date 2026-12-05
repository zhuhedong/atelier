use atelier_protocol::{ChannelKind, FrameHeader, ProtocolError, decode_control, encode_control, frame_flags};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound for a single IPC control/stream payload (32 MiB).
pub const MAX_FRAME_PAYLOAD: u32 = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum FramingError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("frame payload too large: {0} bytes (max {MAX_FRAME_PAYLOAD})")]
    PayloadTooLarge(u32),
}

/// A decoded multiplexed IPC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFrame {
    pub flags: u8,
    pub channel: ChannelKind,
    pub stream_id: u16,
    pub payload: Vec<u8>,
}

impl IpcFrame {
    pub fn control<T: Serialize>(msg: &T) -> Result<Self, ProtocolError> {
        Ok(Self {
            flags: frame_flags::NONE,
            channel: ChannelKind::Control,
            stream_id: 0,
            payload: encode_control(msg)?,
        })
    }

    pub fn control_high_priority<T: Serialize>(msg: &T) -> Result<Self, ProtocolError> {
        Ok(Self {
            flags: frame_flags::HIGH_PRIORITY,
            channel: ChannelKind::Control,
            stream_id: 0,
            payload: encode_control(msg)?,
        })
    }

    pub fn binary_stream(stream_id: u16, bytes: Vec<u8>, high_priority: bool) -> Self {
        Self {
            flags: if high_priority {
                frame_flags::HIGH_PRIORITY
            } else {
                frame_flags::NONE
            },
            channel: ChannelKind::BinaryStream,
            stream_id,
            payload: bytes,
        }
    }

    pub fn frame_signal<T: Serialize>(msg: &T) -> Result<Self, ProtocolError> {
        Ok(Self {
            flags: frame_flags::NONE,
            channel: ChannelKind::FrameSignal,
            stream_id: 0,
            payload: encode_control(msg)?,
        })
    }

    pub fn decode_payload<'a, T: Deserialize<'a>>(&'a self) -> Result<T, ProtocolError> {
        decode_control(&self.payload)
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &IpcFrame,
) -> Result<(), FramingError> {
    let len = u32::try_from(frame.payload.len())
        .map_err(|_| FramingError::PayloadTooLarge(u32::MAX))?;
    if len > MAX_FRAME_PAYLOAD {
        return Err(FramingError::PayloadTooLarge(len));
    }
    let header = FrameHeader {
        payload_len: len,
        flags: frame.flags,
        channel: frame.channel,
        stream_id: frame.stream_id,
    };
    writer.write_all(&header.encode()).await?;
    writer.write_all(&frame.payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<IpcFrame, FramingError> {
    let mut header_buf = [0u8; FrameHeader::SIZE];
    reader.read_exact(&mut header_buf).await?;
    let header = FrameHeader::decode(&header_buf)?;
    if header.payload_len > MAX_FRAME_PAYLOAD {
        return Err(FramingError::PayloadTooLarge(header.payload_len));
    }
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    Ok(IpcFrame {
        flags: header.flags,
        channel: header.channel,
        stream_id: header.stream_id,
        payload,
    })
}
