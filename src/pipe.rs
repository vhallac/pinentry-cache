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
    Nop,
}

pub struct RequestPipe;
pub struct ResponsePipe;

trait PipeIncoming {
    fn received(&self, line: String) -> Received;
}

impl PipeIncoming for RequestPipe {
    fn received(&self, line: String) -> Received {
        Received::ReqData(line)
    }
}

impl PipeIncoming for ResponsePipe {
    fn received(&self, line: String) -> Received {
        Received::RspData(line)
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
                            break;
                        }
                        Ok (_n) => {
                            if let Err(e) = incoming_tx.send(pipe_incoming.received(line)).await {
                                eprintln!("Failed to send incoming data: {e}");
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("Error reading data: {e}");
                            break;
                        }
                    }
                }

                maybe_rsp = outgoing_rx.recv() => {
                    match maybe_rsp {
                        Some(Action::Nop) => {
                        }
                        Some(Action::SendOutput(out_line)) => {
                            if let Err(e) = output.write(out_line.as_bytes()).await {
                                eprintln!("Failed to send output: {e}");
                                break;
                            }
                            if let Err(e) = output.flush().await {
                                eprintln!("Failed to send output: {e}");
                                break;
                            }
                        }
                        None => {
                            eprintln!("Channel is closed");
                            break;
                        }
                    }
                }
            }
        }
    }

    pub async fn wait(&mut self) {
        if let Some(handle) = self.handle.take() {
            if let Err(e) = handle.await {
                eprintln!("Task execution failed: {e}");
            }
        }
    }
}
