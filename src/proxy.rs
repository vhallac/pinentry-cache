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

use crate::cache::*;
use crate::pipe::*;
use log::{error, info, warn};
use std::process::Stdio;
use tokio::io;
use tokio::process::Command;
use tokio::select;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::JoinHandle;

enum ProxyAction<'a> {
    StoreKeyInfo(&'a str),
    StoreError(&'a str),
    MaybeReturnCachedPin,
    AdditionalData(&'a str),
    QuitAfterResponse,
    ResponseOk,
    Nothing,
}

struct CachingProxy {
    child: tokio::process::Child,
    _handle: Option<JoinHandle<()>>,
}

impl CachingProxy {
    pub async fn new() -> io::Result<Self> {
        let executable = crate::config::get_pinentry_program();
        info!("Configured pinentry program is {executable}");

        let mut child = Command::new(executable)
            // TODO .args(args)
            // TODO: allow config to contain entire command line
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to start pinentry '{}': {}", executable, e),
                )
            })?;
        info!("Started the real pinentry successully");

        let child_stdin = child.stdin.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Child process stdin is unavailable",
            )
        })?;
        let child_stdout = child.stdout.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Child process stdout is unavailable",
            )
        })?;
        let (tx_child, rx_child): (Sender<Received>, Receiver<Received>) = mpsc::channel(32);

        let request = WatchedPipe::new(RequestPipe, io::stdin(), child_stdin, tx_child.clone());
        let response = WatchedPipe::new(ResponsePipe, child_stdout, io::stdout(), tx_child);

        let rv = CachingProxy {
            child: child,
            _handle: Some(Self::hook_loop(rx_child, request, response)),
        };

        Ok(rv)
    }

    fn hook_loop(
        mut incoming_rx: Receiver<Received>,
        mut request: WatchedPipe,
        mut response: WatchedPipe,
    ) -> JoinHandle<()> {
        let mut maybe_key_info: Option<String> = None;
        let mut maybe_error_info: Option<String> = None;
        let mut cache_next_data_as_pin: bool = false;
        let mut quit_after_response: bool = false;
        let handle = tokio::spawn(async move {
            loop {
                select! {
                    maybe_rsp = incoming_rx.recv() => {
                        let stat = match maybe_rsp {
                            Some(Received::ReqData(line)) => {
                                let suppress_output: bool = match Self::process_request(&line) {
                                    ProxyAction::StoreKeyInfo(info) => {
                                        maybe_key_info = Some(info.to_string());
                                        false
                                    }

                                    ProxyAction::StoreError(info) => {
                                        maybe_error_info = Some(info.to_string());
                                        false
                                    }

                                    ProxyAction::MaybeReturnCachedPin if maybe_error_info == None => {
                                        cache_next_data_as_pin = true;
                                        let mut skip = false;
                                        if let Some(cached_key) = Self::maybe_get_cached_pin(&maybe_key_info).await {

                                            let key_response = format!("D {cached_key}\nOK\n");
                                            if let Ok(_v) = response.output_line(&key_response).await {
                                                cache_next_data_as_pin = false;
                                                skip = true;
                                            }
                                        }
                                        skip
                                    }
                                    ProxyAction::MaybeReturnCachedPin => {
                                        cache_next_data_as_pin = true;
                                        false
                                    }

                                    ProxyAction::QuitAfterResponse => {
                                        quit_after_response = true;
                                        false
                                    }

                                    _ => false
                                };
                                if !suppress_output {
                                    request.output_line(&line).await
                                } else {
                                    Ok(())
                                }
                            }
                            Some(Received::RspData(line)) => {
                                let final_action = match Self::process_response(&line) {
                                    ProxyAction::AdditionalData(data) => {
                                        if cache_next_data_as_pin {
                                            cache_next_data_as_pin = false;
                                            if let Some(ref key_info) = maybe_key_info {
                                                if let Err(e) = cache_pin(key_info.as_str(), &data).await {
                                                    error!("Failed to cache pin: {e}");
                                                }
                                            }
                                        }
                                        false
                                    }
                                    ProxyAction::ResponseOk => quit_after_response,
                                    _ => false
                                };
                                let rv = response.output_line(&line).await;
                                if final_action {
                                    break;
                                }
                                rv
                            }
                            Some(Received::Stopping) => {
                                warn!("One pipe died. Stopping proxy.");
                                break;
                            }
                            None => {
                                warn!("Proxy: Channel is closed");
                                break;
                            }
                        };
                        if let Err(e) = stat {
                            error!("Unexpected error: {e}");
                            break;
                        }
                    }
                }
            }
            let _ = request.stop().await;
            let _ = response.stop().await;
            tokio::join!(request.wait(), response.wait(),);

            info!("Proxy: done");
        });
        handle
    }

    fn process_request<'a>(line: &'a str) -> ProxyAction<'a> {
        let (command, param) = line.split_once(' ').unwrap_or((line, ""));
        match command.to_lowercase().as_str() {
            "setkeyinfo" => ProxyAction::StoreKeyInfo(param),
            "seterror" => ProxyAction::StoreError(param),
            "getpin" => ProxyAction::MaybeReturnCachedPin,
            "bye" => ProxyAction::QuitAfterResponse,
            _ => ProxyAction::Nothing,
        }
    }

    fn process_response<'a>(line: &'a str) -> ProxyAction<'a> {
        let (command, param) = line.split_once(' ').unwrap_or((line, ""));
        match command.to_lowercase().as_str() {
            "d" => ProxyAction::AdditionalData(param),
            "ok" => ProxyAction::ResponseOk,
            _ => ProxyAction::Nothing,
        }
    }

    async fn maybe_get_cached_pin(maybe_key_info: &Option<String>) -> Option<String> {
        match maybe_key_info {
            Some(key_info) if is_pin_cached(key_info).await => {
                match read_cached_pin(key_info.as_str()).await {
                    Ok(pin) => Some(pin),
                    Err(e) => {
                        error!("Failed to read cached pin: {e}");
                        None
                    }
                }
            }
            _ => None,
        }
    }

    pub async fn wait(&mut self) {
        let _ = self.child.wait().await;
        if let Some(h) = self._handle.take() {
            let _ = h.await;
        }
    }
}

pub async fn run() -> Result<(), String> {
    let mut proxy = CachingProxy::new()
        .await
        .map_err(|e| format!("**ERROR: {e}"))?;
    proxy.wait().await;
    Ok(())
}
