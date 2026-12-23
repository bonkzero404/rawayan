use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rawayan_proto::assembler;
use rawayan_proto::conn::ConnectionError;
use rawayan_proto::stream::{self as proto, StreamId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::connection::ConnRef;

/// Why a write on a [`SendStream`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The peer sent STOP_SENDING with this code.
    Stopped(u64),
    /// The connection ended.
    ConnectionLost(ConnectionError),
    /// Already finished or reset.
    ClosedStream,
}

/// Why a read on a [`RecvStream`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The peer reset the stream with this code.
    Reset(u64),
    /// The connection ended.
    ConnectionLost(ConnectionError),
    /// Already stopped, or read past a reset.
    ClosedStream,
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped(code) => write!(f, "peer stopped the stream with code {code}"),
            Self::ConnectionLost(e) => write!(f, "connection lost: {e}"),
            Self::ClosedStream => f.write_str("stream already finished or reset"),
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reset(code) => write!(f, "peer reset the stream with code {code}"),
            Self::ConnectionLost(e) => write!(f, "connection lost: {e}"),
            Self::ClosedStream => f.write_str("stream already stopped or reset"),
        }
    }
}

impl std::error::Error for WriteError {}
impl std::error::Error for ReadError {}

impl From<WriteError> for io::Error {
    fn from(e: WriteError) -> Self {
        let kind = match e {
            WriteError::Stopped(_) => io::ErrorKind::ConnectionReset,
            WriteError::ConnectionLost(_) => io::ErrorKind::ConnectionAborted,
            WriteError::ClosedStream => io::ErrorKind::NotConnected,
        };
        io::Error::new(kind, e)
    }
}

impl From<ReadError> for io::Error {
    fn from(e: ReadError) -> Self {
        let kind = match e {
            ReadError::Reset(_) => io::ErrorKind::ConnectionReset,
            ReadError::ConnectionLost(_) => io::ErrorKind::ConnectionAborted,
            ReadError::ClosedStream => io::ErrorKind::NotConnected,
        };
        io::Error::new(kind, e)
    }
}

/// The sending half of a stream. Dropping it finishes the stream.
pub struct SendStream {
    conn: Arc<ConnRef>,
    id: StreamId,
    /// The connection's 0-RTT epoch when the handle was made.
    epoch: u64,
    /// Finished or reset.
    done: bool,
    /// Reset by [`SendStream::reset`].
    reset: bool,
}

impl SendStream {
    pub(crate) fn new(conn: Arc<ConnRef>, id: StreamId, epoch: u64) -> Self {
        Self {
            conn,
            id,
            epoch,
            done: false,
            reset: false,
        }
    }

    /// This stream's ID.
    pub fn id(&self) -> StreamId {
        self.id
    }

    fn poll_send(&mut self, cx: &Context<'_>, data: &[u8]) -> Poll<Result<usize, WriteError>> {
        let (id, epoch) = (self.id, self.epoch);
        self.conn
            .with(|c, wake| {
                if let Some(e) = c.error() {
                    return Poll::Ready(Err(WriteError::ConnectionLost(e.clone())));
                }
                if c.epoch != epoch {
                    return Poll::Ready(Err(WriteError::ClosedStream));
                }
                // Every outcome but a refusal may have queued a frame (data, or *_BLOCKED).
                match c.conn.streams().write(id, data) {
                    Ok(n) => {
                        *wake = true;
                        Poll::Ready(Ok(n))
                    }
                    Err(proto::WriteError::Blocked) => {
                        *wake = true;
                        c.wakers.writers.insert(id, cx.waker().clone());
                        Poll::Pending
                    }
                    Err(proto::WriteError::Stopped(code)) => {
                        Poll::Ready(Err(WriteError::Stopped(code)))
                    }
                    Err(proto::WriteError::ClosedStream) => {
                        Poll::Ready(Err(WriteError::ClosedStream))
                    }
                }
            })
            .unwrap_or(Poll::Ready(Err(WriteError::ConnectionLost(
                ConnectionError::LocallyClosed,
            ))))
    }

    /// Queues as much of `data` as flow control allows, waiting for credit
    /// if there is none, and returns how much.
    pub async fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        poll_fn(|cx| self.poll_send(cx, data)).await
    }

    /// Writes all of `data`, waiting for credit as it runs out. After an error, part of it may have been sent.
    pub async fn write_all(&mut self, mut data: &[u8]) -> Result<(), WriteError> {
        while !data.is_empty() {
            let n = self.write(data).await?;
            data = data.get(n..).unwrap_or_default();
        }
        Ok(())
    }

    /// Ends the stream after the data already written.
    pub fn finish(&mut self) -> Result<(), WriteError> {
        let id = self.id;
        let r = self.end(|s| s.finish(id));
        self.done |= r.is_ok();
        r
    }

    /// Higher priorities send first, and a busy one holds lower ones back; streams of equal
    /// priority share the connection round-robin. Streams start at 0. Writes blocked on
    /// connection credit (MAX_DATA or `send_window`) also resume highest priority first, in the
    /// order they blocked within a priority; changing the priority of a blocked write moves it.
    pub fn set_priority(&self, priority: i32) -> Result<(), WriteError> {
        let id = self.id;
        self.end(|s| s.set_priority(id, priority))
    }

    /// Abandons the stream with RESET_STREAM; unsent data is dropped.
    pub fn reset(&mut self, code: u64) -> Result<(), WriteError> {
        let id = self.id;
        let r = self.end(|s| s.reset(id, code));
        self.done |= r.is_ok();
        self.reset |= r.is_ok();
        r
    }

    /// Finishes the stream if that has not happened yet, then waits until the
    /// peer has acknowledged all of its data and its end. Await this before
    /// dropping the last handle on the connection: that closes it at once and
    /// discards anything the peer has not acknowledged.
    pub async fn finished(&mut self) -> Result<(), WriteError> {
        if self.reset {
            return Err(WriteError::ClosedStream);
        }
        if !self.done {
            self.finish()?;
        }
        poll_fn(|cx| self.poll_finished(cx)).await
    }

    fn poll_finished(&self, cx: &Context<'_>) -> Poll<Result<(), WriteError>> {
        let (id, epoch) = (self.id, self.epoch);
        self.conn
            .with(|c, _| {
                if c.epoch != epoch {
                    return Poll::Ready(Err(WriteError::ClosedStream));
                }
                match c.sent.get(&id) {
                    Some(Some(Ok(()))) => return Poll::Ready(Ok(())),
                    Some(Some(Err(code))) => return Poll::Ready(Err(WriteError::Stopped(*code))),
                    _ => {}
                }
                if let Some(e) = c.error() {
                    return Poll::Ready(Err(WriteError::ConnectionLost(e.clone())));
                }
                c.wakers.writers.insert(id, cx.waker().clone());
                Poll::Pending
            })
            .unwrap_or(Poll::Ready(Err(WriteError::ConnectionLost(
                ConnectionError::LocallyClosed,
            ))))
    }

    fn end(
        &self,
        f: impl FnOnce(&mut proto::Streams) -> Result<(), proto::WriteError>,
    ) -> Result<(), WriteError> {
        let epoch = self.epoch;
        self.conn
            .with(|c, wake| {
                if let Some(e) = c.error() {
                    return Err(WriteError::ConnectionLost(e.clone()));
                }
                if c.epoch != epoch {
                    return Err(WriteError::ClosedStream);
                }
                *wake = true;
                f(c.conn.streams()).map_err(|e| match e {
                    proto::WriteError::Stopped(code) => WriteError::Stopped(code),
                    proto::WriteError::Blocked | proto::WriteError::ClosedStream => {
                        WriteError::ClosedStream
                    }
                })
            })
            .unwrap_or(Err(WriteError::ConnectionLost(
                ConnectionError::LocallyClosed,
            )))
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        let (id, epoch) = (self.id, self.epoch);
        let done = self.done;
        self.conn.with(|c, wake| {
            // The ID now names a stream opened after a refused 0-RTT, which is not this one.
            if c.epoch != epoch {
                return;
            }
            c.wakers.writers.remove(&id);
            c.sent.remove(&id);
            if !done {
                *wake = c.conn.streams().finish(id).is_ok();
            }
        });
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send(cx, buf).map_err(Into::into)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Finishes the stream; it does not wait for the peer's acknowledgement.
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(this.finish().map_err(Into::into))
    }
}

/// Bytes from [`RecvStream::read_chunk`]. Dropping it hands the buffer back for a later
/// chunk to reuse; `Vec::from` keeps the buffer instead.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Chunk(Vec<u8>);

impl std::ops::Deref for Chunk {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Chunk> for Vec<u8> {
    fn from(mut chunk: Chunk) -> Self {
        std::mem::take(&mut chunk.0)
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        assembler::recycle(std::mem::take(&mut self.0));
    }
}

/// The receiving half of a stream. Dropping it before the end sends
/// STOP_SENDING with code 0.
pub struct RecvStream {
    conn: Arc<ConnRef>,
    id: StreamId,
    /// The connection's 0-RTT epoch when the handle was made.
    epoch: u64,
    /// Part of a chunk that an [`AsyncRead`] caller had no room for.
    chunk: Vec<u8>,
    pos: usize,
    /// Read to the end or stopped.
    done: bool,
}

impl RecvStream {
    pub(crate) fn new(conn: Arc<ConnRef>, id: StreamId, epoch: u64) -> Self {
        Self {
            conn,
            id,
            epoch,
            chunk: Vec::new(),
            pos: 0,
            done: false,
        }
    }

    /// This stream's ID.
    pub fn id(&self) -> StreamId {
        self.id
    }

    fn poll_chunk(&mut self, cx: &Context<'_>) -> Poll<Result<Option<Vec<u8>>, ReadError>> {
        if self.pos < self.chunk.len() {
            let rest = std::mem::take(&mut self.chunk).split_off(self.pos);
            self.pos = 0;
            return Poll::Ready(Ok(Some(rest)));
        }
        if self.done {
            return Poll::Ready(Ok(None));
        }
        let (id, epoch) = (self.id, self.epoch);
        let r = self
            .conn
            .with(|c, wake| {
                if c.epoch != epoch {
                    return Poll::Ready(Err(ReadError::ClosedStream));
                }
                let r = c.conn.streams().read(id);
                // Data frees MAX_STREAM_DATA credit; an end or a reset can free a stream for MAX_STREAMS.
                *wake = r != Err(proto::ReadError::Blocked);
                match r {
                    Ok(chunk) => Poll::Ready(Ok(chunk)),
                    Err(proto::ReadError::Blocked) => match c.error() {
                        Some(e) => Poll::Ready(Err(ReadError::ConnectionLost(e.clone()))),
                        None => {
                            c.wakers.readers.insert(id, cx.waker().clone());
                            Poll::Pending
                        }
                    },
                    Err(proto::ReadError::Reset(code)) => Poll::Ready(Err(ReadError::Reset(code))),
                    Err(proto::ReadError::ClosedStream) => {
                        Poll::Ready(Err(ReadError::ClosedStream))
                    }
                }
            })
            .unwrap_or(Poll::Ready(Err(ReadError::ConnectionLost(
                ConnectionError::LocallyClosed,
            ))));
        if matches!(r, Poll::Ready(Ok(None))) {
            self.done = true;
        }
        r
    }

    /// The next chunk in order, or `None` at the end of the stream.
    pub async fn read_chunk(&mut self) -> Result<Option<Chunk>, ReadError> {
        poll_fn(|cx| self.poll_chunk(cx))
            .await
            .map(|c| c.map(Chunk))
    }

    /// Asks the peer to stop sending with STOP_SENDING; unread data is dropped.
    pub fn stop(&mut self, code: u64) -> Result<(), ReadError> {
        let (id, epoch) = (self.id, self.epoch);
        let r = self
            .conn
            .with(|c, wake| {
                if c.epoch != epoch {
                    return Err(ReadError::ClosedStream);
                }
                *wake = true;
                c.conn
                    .streams()
                    .stop(id, code)
                    .map_err(|_| ReadError::ClosedStream)
            })
            .unwrap_or(Err(ReadError::ClosedStream));
        self.done |= r.is_ok();
        r
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        assembler::recycle(std::mem::take(&mut self.chunk));
        let (id, epoch) = (self.id, self.epoch);
        let done = self.done;
        self.conn.with(|c, wake| {
            if c.epoch != epoch {
                return;
            }
            c.wakers.readers.remove(&id);
            if !done {
                let _ = c.conn.streams().stop(id, 0);
            }
            *wake = true;
        });
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos >= this.chunk.len() {
            match ready!(this.poll_chunk(cx)) {
                Ok(Some(chunk)) => {
                    assembler::recycle(std::mem::replace(&mut this.chunk, chunk));
                    this.pos = 0;
                }
                Ok(None) => return Poll::Ready(Ok(())),
                Err(e) => return Poll::Ready(Err(e.into())),
            }
        }
        let rest = this.chunk.get(this.pos..).unwrap_or_default();
        let n = rest.len().min(buf.remaining());
        buf.put_slice(rest.get(..n).unwrap_or_default());
        this.pos += n;
        if this.pos >= this.chunk.len() {
            assembler::recycle(std::mem::take(&mut this.chunk));
            this.pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}
