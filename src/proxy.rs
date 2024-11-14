use std::process::Stdio;
use tokio::io;
use tokio::sync::mpsc::{self, Sender, Receiver};
use tokio::process::Command;
use tokio::select;
use tokio::task::JoinHandle;
use crate::pipe::*;

enum ProxyAction<'a> {
    StoreKeyInfo(&'a str),
    CacheOrProvidePin(&'a str),
    Nothing,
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
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to start pinentry '{}': {}", executable, e)))?;

        let child_stdin = child.stdin.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Child process stdin is unavailable")
        })?;
        let child_stdout = child.stdout.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Child process stdout is unavailable")
        })?;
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
        let mut key_info: Option<String> = None;
        let handle = tokio::spawn(async move {
            loop {
                select! {
                    maybe_rsp = incoming_rx.recv() => {
                        let stat = match maybe_rsp {
                            Some(Received::ReqData(line)) => {
                                eprintln!("got received: {line}");
                                let suppress_output: bool = match Self::process_request(&line) {
                                    ProxyAction::StoreKeyInfo(info) => {
                                        key_info = Some(info.to_string());
                                        false
                                    }
                                    _ => false
                                };
                                if !suppress_output {
                                    CachingProxy::output_line(&req_outgoing_tx, &line, "caller").await
                                } else {
                                    Ok(())
                                }
                            }
                            Some(Received::RspData(line)) => {
                                eprintln!("got rsp: {line}");
                                CachingProxy::output_line(&rsp_outgoing_tx, &line, "child").await
                            }
                            None => {
                                // This will be reached on normal quit as well. Do not print an error.
                                break;
                            }
                        };
                        if let Err(e) = stat {
                            eprintln!("{e}");
                            break;
                        }
                    }
                }
            }
        });
        handle
    }

    fn process_request(line: &String) -> ProxyAction {
        let (command, param) = line.split_once(' ').unwrap_or((line, ""));

        match command.to_lowercase().as_str() {
            "setkeyinfo" => {
                ProxyAction::StoreKeyInfo(param)
            }
            _ => ProxyAction::Nothing
        }
    }

    async fn output_line(tx: &Sender<Action>, line: &String, destination: &str) -> io::Result<()> {
        tx.send(Action::SendOutput(line.to_string())).await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Failed to send action to {destination}: {e}")))
    }

    pub async fn wait(&mut self) {
        tokio::join!(
            self.request.wait(),
            self.response.wait(),
        );
    }
}

pub async fn run() -> Result<(), String>{
    let mut proxy = CachingProxy::new().await
        .map_err(|e| { format!("**ERROR: {e}") })?;
    proxy.wait().await;
    Ok(())
}
