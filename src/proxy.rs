use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use tokio::io::{self, BufReader, AsyncRead, BufWriter, AsyncWrite, AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{self, Sender, Receiver};
use tokio::process::Command;
use tokio::select;
use tokio::task::JoinHandle;

enum Received {
    ReqData(String),
    RspData(String),
}

enum Action {
    SendOutput(String),
    Nop,
}

struct RequestPipe;
struct ResponsePipe;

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

struct WatchedPipe
{
    task: Option<Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>>,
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
        let task = {
            // Move values into the closure
            let reader = BufReader::new(input);   // Wrap input with BufReader
            let writer = BufWriter::new(output); // Wrap output with BufWriter

            Box::new(move || {
                let future = WatchedPipe::main_loop(
                    reader,
                    writer,
                    incoming_tx,
                    outgoing_rx,
                    pipe_incoming,
                );
                Box::pin(future) as Pin<Box<dyn Future<Output = ()> + Send>>
            })
        };

        Self {
            task: Some(task),
            handle: None,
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
                            incoming_tx.send(pipe_incoming.received(line)).await
                                .expect("Failed to send line to incoming channel");
                        }
                        Err(e) => {
                            eprintln!("Error reading data: {}", e);
                            break;
                        }
                    }
                }

                maybe_rsp = outgoing_rx.recv() => {
                    match maybe_rsp {
                        Some(Action::Nop) => {
                        }
                        Some(Action::SendOutput(out_line)) => {
                            let err = "Failed to send outgoing action to pipe";
                            output.write(out_line.as_bytes()).await
                                .expect(err);
                            output.flush().await
                                .expect(err);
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

    pub fn run(&mut self) {
        if let Some(main) = self.task.take() {
            self.handle = Some(tokio::spawn(main()));
        }
    }

    pub async fn wait(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.await.expect("Task execution failed");
        }
    }
}

struct CachingProxy {
    _child: tokio::process::Child,
    request: WatchedPipe,
    response: WatchedPipe,
    _handle: JoinHandle<()>,
}

impl CachingProxy {
    pub async fn new() -> io::Result<Self> {
        let executable = crate::config::get_pinentry_program();

        let mut child = Command::new(executable)
        // TODO .args(args)
        // TODO: allow config to contain entire command line
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to start pinentry {executable}");

        let child_stdin = child.stdin.take().expect("couldn't capture stdin");
        let child_stdout = child.stdout.take().expect("couldn't capture stdout");
        let (tx_child, rx_child): (Sender<Received>, Receiver<Received>) = mpsc::channel(32);
        let (tx_request, rx_request): (Sender<Action>, Receiver<Action>) = mpsc::channel(32);
        let (tx_response, rx_response): (Sender<Action>, Receiver<Action>) = mpsc::channel(32);

        let request = WatchedPipe::new(RequestPipe, io::stdin(), child_stdin, tx_child.clone(), rx_request);
        let response = WatchedPipe::new(ResponsePipe, child_stdout, io::stdout(), tx_child.clone(), rx_response);


        let rv = CachingProxy {
            _child: child,
            request: request,
            response: response,
            _handle: CachingProxy::hook_loop(rx_child, tx_request, tx_response),
        };
        // let add_next_response_to_key_info_1 = Arc::new(RwLock::new(false));
        // let add_next_response_to_key_info_2 = add_next_response_to_key_info_1.clone();
        // let add_next_response_to_key_info_3 = add_next_response_to_key_info_1.clone();

        // rv.request.on(move |line| CachingProxy::is_key_info(line), move |_line| { eprintln!("{}", _line); *add_next_response_to_key_info_1.write().unwrap() = true});

        // rv.response.on(move |_line| *add_next_response_to_key_info_2.read().unwrap(), move |line| { eprintln!("{line}"); *add_next_response_to_key_info_3.write().unwrap() = false; } );


        Ok(rv)
    }

    fn hook_loop(
        mut incoming_rx: Receiver<Received>,
        req_outgoing_tx: Sender<Action>,
        rsp_outgoing_tx: Sender<Action>,
    ) -> JoinHandle<()> {
        let handle = tokio::spawn(async move {
            loop {
                select! {
                    maybe_rsp = incoming_rx.recv() => {
                        match maybe_rsp {
                            Some(Received::ReqData(line)) => {
                                eprintln!("got received: {line}");
                                req_outgoing_tx.send(Action::SendOutput(line)).await.expect("Failed to send action");
                            }
                            Some(Received::RspData(line)) => {
                                eprintln!("got rsp: {line}");
                                rsp_outgoing_tx.send(Action::SendOutput(line)).await.expect("Failed to send action");
                            }
                            None => {
                                eprintln!("Channel is closed");
                                break;
                            }
                        }
                    }
                }
            }
        });
        handle
    }

    pub async fn run(&mut self) {
        self.request.run();
        self.response.run();
    }

    pub async fn wait(&mut self) {
        eprintln!("Waiting");
        tokio::join!(
            self.request.wait(),
            self.response.wait(),
        );
        eprintln!("Done");
    }
}

pub async fn run() -> Result<(), String>{
    let mut proxy = CachingProxy::new().await.expect("Failed to run");
    proxy.run().await;
    proxy.wait().await;
    Ok(())
}
