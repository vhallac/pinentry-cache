use std::process::Stdio;
use tokio::io::{self, BufReader, AsyncRead, BufWriter, AsyncWrite, AsyncBufReadExt, AsyncWriteExt};
use tokio::io::{Stdin, Stdout};
use tokio::sync::mpsc::{self, Sender, Receiver};
use tokio::process::{Command, ChildStdin, ChildStdout};
use tokio::select;
use tokio::task::JoinHandle;

enum HookReq {
    ReqData(String),
    RspData(String),
}

enum HookRsp {
    InjectOutput(String),
    Nop,
}

struct ReqPipe;
struct RspPipe;

trait HookReqGenerator {
    fn req(self, line: String) -> HookReq;
}

impl HookReqGenerator for ReqPipe {
    fn req(self, line: String) -> HookReq {
        HookReq::ReqData(line)
    }
}

impl HookReqGenerator for RspPipe {
    fn req(self, line: String) -> HookReq {
        HookReq::RspData(line)
    }
}

struct WatchedPipe<G, I, O>
where
    G: HookReqGenerator + 'static,
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin + Send  + 'static,
{
    input: Option<BufReader<I>>,
    output: Option<BufWriter<O>>,
    hook_req: Option<Sender<HookReq>>,
    hook_rsp: Option<Receiver<HookRsp>>,
    hook_req_generator: G,
    handle: Option<JoinHandle<()>>,
}

impl<G, I, O> WatchedPipe<G, I, O>
where
    G: HookReqGenerator + 'static,
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(hook_req_generator: G, input: I, output: O, hook_req: Sender<HookReq>, hook_rsp: Receiver<HookRsp>) -> Self {
        Self {
            input: Some(io::BufReader::new(input)),
            output: Some(io::BufWriter::new(output)),
            hook_req: Some(hook_req),
            hook_rsp: Some(hook_rsp),
            hook_req_generator: hook_req_generator,
            handle: None,
        }
    }

    pub fn run(&mut self) {
        if let (Some(mut input), Some(mut output), Some(mut tx), Some(mut rx)) = (
            self.input.take(),
            self.output.take(),
            self.hook_req.take(),
            self.hook_rsp.take(),
        ) {
            let handle = tokio::spawn(async move {
                loop {
                    let mut line = String::new();
                    select! {
                        len_or_err = input.read_line(&mut line) => {
                            match len_or_err {
                                Ok(0) => {
                                    break;
                                }
                                Ok (n) => {
                                    // TODO: Req or RSP depends on instance
                                    tx.send(self.hook_req_generator.req(line)).await.expect("Failed to send line to hook");
                                }
                                Err(e) => {
                                    eprintln!("Error reading data: {}", e);
                                    break;
                                }
                            }
                        }

                        maybe_rsp = rx.recv() => {
                            match maybe_rsp {
                                Some(HookRsp::Nop) => {
                                }
                                Some(HookRsp::InjectOutput(outLine)) => {
                                    output.write(outLine.as_bytes()).await;
                                    output.flush().await;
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
            self.handle = Some(handle);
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
    request: WatchedPipe<ReqPipe, Stdin, ChildStdin>,
    response: WatchedPipe<RspPipe, ChildStdout, Stdout>,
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
        let (tx_child, rx_child): (Sender<HookReq>, Receiver<HookReq>) = mpsc::channel(32);
        let (tx_request, rx_request): (Sender<HookRsp>, Receiver<HookRsp>) = mpsc::channel(32);
        let (tx_response, rx_response): (Sender<HookRsp>, Receiver<HookRsp>) = mpsc::channel(32);

        let request = WatchedPipe::new(ReqPipe, io::stdin(), child_stdin, tx_child.clone(), rx_request);
        let response = WatchedPipe::new(RspPipe, child_stdout, io::stdout(), tx_child.clone(), rx_response);

        let rv = CachingProxy {
            _child: child,
            request: request,
            response: response,
        };
        // let add_next_response_to_key_info_1 = Arc::new(RwLock::new(false));
        // let add_next_response_to_key_info_2 = add_next_response_to_key_info_1.clone();
        // let add_next_response_to_key_info_3 = add_next_response_to_key_info_1.clone();

        // rv.request.on(move |line| CachingProxy::is_key_info(line), move |_line| { eprintln!("{}", _line); *add_next_response_to_key_info_1.write().unwrap() = true});

        // rv.response.on(move |_line| *add_next_response_to_key_info_2.read().unwrap(), move |line| { eprintln!("{line}"); *add_next_response_to_key_info_3.write().unwrap() = false; } );


        Ok(rv)
    }

    pub async fn run(&mut self) {
        self.request.run();
        self.response.run();
    }

    pub async fn wait(&mut self) {
        tokio::join!(
            self.request.wait(),
            self.response.wait());
    }

    fn is_key_info(line: &String) -> bool {
        line.starts_with("SETKEYINFO")
    }
}

pub async fn run() -> Result<(), String>{
    let mut proxy = CachingProxy::new().await.expect("Failed to run");
    proxy.run().await;
    proxy.wait().await;
    Ok(())
}
