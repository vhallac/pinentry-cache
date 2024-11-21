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
use tokio::io::{BufReader, AsyncRead, BufWriter, AsyncWrite, AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{Sender, Receiver};
use tokio::select;
use tokio::task::JoinHandle;

pub enum Received {
    ReqData(String),
    RspData(String),
}

pub enum Action {
    SendOutput(String),
    Stop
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

pub struct WatchedPipe
{
    handle: Option<JoinHandle<()>>,
}

impl WatchedPipe
{
    pub fn new<G, I, O>(
        pipe_incoming: G,
        input: I,
        output: O,
        incoming_tx: Sender<Received>,
        outgoing_rx: Receiver<Action>
    ) -> Self
    where
        G: PipeIncoming + Send + 'static,
        I: AsyncRead + Unpin + Send + 'static,
        O: AsyncWrite + Unpin + Send + 'static,
    {
        let reader = BufReader::new(input);   // Wrap input with BufReader
        let writer = BufWriter::new(output); // Wrap output with BufWriter

        let handle = tokio::spawn(async move {
            WatchedPipe::main_loop(
                reader,
                writer,
                incoming_tx,
                outgoing_rx,
                pipe_incoming,
            ).await;
        });

        Self {
            handle: Some(handle),
        }
    }

    async fn main_loop<G, I, O>(
        mut input: BufReader<I>,
        mut output: BufWriter<O>,
        incoming_tx: Sender<Received>,
        mut outgoing_rx: Receiver<Action>,
        pipe_incoming: G,
    )
    where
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
                            trace!("{}: input closed. Waiting for quit command.", pipe_incoming.kind());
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
                            if let Err(e) = output.flush().await {
                                error!("{}: failed to send output/wait: {e}, ", pipe_incoming.kind());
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

    pub async fn wait(&mut self) {
        if let Some(handle) = self.handle.take() {
            if let Err(e) = handle.await {
                error!("Task execution failed: {e}");
            }
        }
    }
}
