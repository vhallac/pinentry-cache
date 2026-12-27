// pinentry-cache: cache passphrases entered using the assuan protocol
// Copyright (C) 2024 Ahmet Vedat Hallac

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use log::{error, info, trace, warn};
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::select;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::JoinHandle;

pub enum Received {
    ReqData(String),
    RspData(String),
    Stopping,
}

enum Action {
    SendOutput(String),
    Stop,
}

pub struct RequestPipe;
pub struct ResponsePipe;

pub trait PipeIncoming {
    fn received(&self, line: String) -> Received;

    fn kind(&self) -> &'static str;
}

impl PipeIncoming for RequestPipe {
    fn received(&self, line: String) -> Received {
        Received::ReqData(line)
    }

    fn kind(&self) -> &'static str {
        "request"
    }
}

impl PipeIncoming for ResponsePipe {
    fn received(&self, line: String) -> Received {
        Received::RspData(line)
    }

    fn kind(&self) -> &'static str {
        "response"
    }
}

pub struct WatchedPipe {
    kind: &'static str,
    handle: Option<JoinHandle<()>>,
    tx: Sender<Action>,
}

impl WatchedPipe {
    pub fn new<G, I, O>(
        pipe_incoming: G,
        input: I,
        output: O,
        incoming_tx: Sender<Received>,
    ) -> Self
    where
        G: PipeIncoming + Send + 'static,
        I: AsyncRead + Unpin + Send + 'static,
        O: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx): (Sender<Action>, Receiver<Action>) = mpsc::channel(32);
        let kind = pipe_incoming.kind();

        let handle = tokio::spawn(async move {
            WatchedPipe::main_loop(
                BufReader::new(input),
                output,
                incoming_tx,
                rx,
                pipe_incoming,
            )
            .await;
        });

        Self {
            kind: kind,
            handle: Some(handle),
            tx: tx,
        }
    }

    async fn main_loop<G, I, O>(
        mut input: BufReader<I>,
        mut output: O,
        incoming_tx: Sender<Received>,
        mut outgoing_rx: Receiver<Action>,
        pipe_incoming: G,
    ) where
        G: PipeIncoming + 'static,
        I: AsyncRead + Unpin + Send + 'static,
        O: AsyncWrite + Unpin + Send + 'static,
    {
        loop {
            let mut line = String::new();
            select! {
                len_or_err = input.read_line(&mut line) => {
                    match len_or_err {
                        Ok(0) => {
                            trace!("{}: input closed. Shutting down.", pipe_incoming.kind());
                            Self::notify_stop(&incoming_tx).await;
                            break;
                        }
                        Ok (_n) => {
                            if let Err(e) = incoming_tx.send(pipe_incoming.received(line.trim().to_string())).await {
                                error!("{}: Failed to send incoming data: {e}", pipe_incoming.kind());
                                break;
                            }
                        }
                        Err(e) => {
                            error!("{}: Error reading data: {e}", pipe_incoming.kind());
                            break;
                        }
                    }
                }

                maybe_rsp = outgoing_rx.recv() => {
                    match maybe_rsp {
                        Some(Action::SendOutput(out_line)) => {
                            trace!("{}: sending output", pipe_incoming.kind());
                            if let Err(e) = output.write(out_line.as_bytes()).await {
                                error!("{}: failed to send output: {e}", pipe_incoming.kind());
                                break;
                            }
                        }
                        Some(Action::Stop) => {
                            trace!("{}: Stopping I/O pipe", pipe_incoming.kind());
                            break;
                        }
                        None => {
                            warn!("{}: Channel is closed", pipe_incoming.kind());
                            break;
                        }
                    }
                }
            }
        }
        info!("{}: done", pipe_incoming.kind());
    }

    async fn notify_stop(tx: &Sender<Received>) {
        if let Err(e) = tx.send(Received::Stopping).await {
            warn!("Failed to stop proxy: {e}");
        }
    }

    pub async fn output_line(&self, line: &String) -> io::Result<()> {
        let output = format!("{line}\n");
        self.tx.send(Action::SendOutput(output)).await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("{}: failed to send output: {e}", self.kind),
            )
        })
    }

    pub async fn stop(&self) -> io::Result<()> {
        self.tx.send(Action::Stop).await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("{}: failed to stop: {e}", self.kind),
            )
        })
    }

    pub async fn wait(&mut self) {
        if let Some(handle) = self.handle.take() {
            if let Err(e) = handle.await {
                error!("Task execution failed: {e}");
            }
        }
    }
}
