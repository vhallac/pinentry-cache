use std::io;
use std::io::BufRead;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::Mutex;
use std::collections::LinkedList;

struct WatchedPipe {
    input: Arc<Mutex<io::BufReader<dyn io::Read + Send + 'static>>>,
    output: Arc<Mutex<dyn io::Write + Send + 'static>>,
    actions: Arc<RwLock<LinkedList<Box<dyn Fn(&String) + Send + Sync + 'static>>>>,
    handle_thread: Option<std::thread::JoinHandle<()>>,
}

impl WatchedPipe {
    pub fn new<I: io::Read + Send + 'static, O: io::Write + Send + 'static>(input: I, output: O) -> Self {
        Self {
            input: Arc::new(Mutex::new(io::BufReader::new(input))),
            output: Arc::new(Mutex::new(output)),
            actions: Arc::new(RwLock::new(LinkedList::new())),
            handle_thread: None,
        }
    }

    pub fn on<C, A>(&mut self, cond: C, action: A)
    where
        C: Fn(&String) -> bool + Send + Sync + 'static,
        A: Fn(&String) + Send + Sync + 'static,
    {
        let actions_clone = self.actions.clone();
        let mut actions = actions_clone.write().unwrap();
        actions.push_back(Box::new(move |line: &String| {
            if cond(&line) {
                action(&line);
            }
        }));
    }

    pub fn run(&mut self) {
        let input = self.input.clone();
        let output = self.output.clone();
        let actions = self.actions.clone();
        let handle = std::thread::spawn(move || {
            let mut the_input = input.lock().unwrap();
            let mut the_output = output.lock().unwrap();
            let mut line = String::new();
            loop {
                if let Ok(size) = the_input.read_line(&mut line) {
                    if size == 0 {
                        break;
                    } else {
                        WatchedPipe::act_on(&*actions.read().unwrap(), &line);
                        the_output.write(line.as_bytes()).expect("Failed to write");
                        the_output.flush().expect("failed to write");
                        line.clear();
                    }
                } else {
                    break;
                }
            }
        });
        self.handle_thread = Some(handle);
    }

    pub fn wait(&mut self) {
        if let Some(handle) = self.handle_thread.take() {
            println!("Waiting");
            handle.join().expect("Failed to wait for pipe completion");
            println!("Done");
        } else {
            println!("Not waiting");
        }
    }

    fn act_on(actions: &LinkedList<Box<dyn Fn(&String) + Send + Sync + 'static>>, line: &String) {
        for action in actions.iter() {
            eprintln!("trying");
            action(line);
        }
    }
}

struct CachingProxy {
    _child: std::process::Child,
    request: WatchedPipe,
    response: WatchedPipe,
}

impl CachingProxy {
    pub fn new() -> io::Result<Self> {
        let executable = crate::config::get_pinentry_program();

        let mut child = std::process::Command::new(executable)
        // TODO .args(args)
        // TODO: allow config to contain entire command line
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("failed to start pinentry {executable}");

        let child_stdin = child.stdin.take().expect("couldn't capture stdin");
        let child_stdout = child.stdout.take().expect("couldn't capture stdout");

        let request = WatchedPipe::new(io::stdin(), child_stdin);
        let response = WatchedPipe::new(child_stdout, io::stdout());

        let mut rv = CachingProxy {
            _child: child,
            request: request,
            response: response,
        };
        let add_next_response_to_key_info_1 = Arc::new(RwLock::new(false));
        let add_next_response_to_key_info_2 = add_next_response_to_key_info_1.clone();
        let add_next_response_to_key_info_3 = add_next_response_to_key_info_1.clone();

        rv.request.on(move |line| CachingProxy::is_key_info(line), move |_line| { eprintln!("{}", _line); *add_next_response_to_key_info_1.write().unwrap() = true});

        rv.response.on(move |_line| *add_next_response_to_key_info_2.read().unwrap(), move |line| { eprintln!("{line}"); *add_next_response_to_key_info_3.write().unwrap() = false; } );


        Ok(rv)
    }

    pub fn run(&mut self) {
        self.request.run();
        self.response.run();
    }

    pub fn wait(&mut self) {
        self.request.wait();
        self.response.wait();
    }

    fn is_key_info(line: &String) -> bool {
        line.starts_with("SETKEYINFO")
    }
}

pub fn run() -> Result<(), String>{
    let mut proxy = CachingProxy::new().expect("Failed to run");
    proxy.run();
    proxy.wait();
    Ok(())
}

// use std::io;

// struct Hook<S> {
//     source: S,
//     buffer: Vec<u8>,
// }

// impl<S> Hook<S> {
//     fn process_hook(&mut self, data: &[u8]) -> io::Result<()> {
//         self.buffer.extend_from_slice(data);

//         while let Some(pos) = self.buffer.iter().position(|x| *x == b'\n') {
//             if pos + 1 < self.buffer.len() {
//                 self.buffer.copy_within(pos + 1.., 0);
//                 self.buffer.truncate(self.buffer.len() - (pos + 1));
//             } else {
//                 self.buffer.clear();
//             }
//         }

//         Ok(())
//     }
// }

// impl<I> io::Read for Hook<I>
// where
//     I: io::Read
// {
//     fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
//         let bytes = self.source.read(buf)?;
// //        self.process_hook(&buf[..bytes])?;
//         Ok(bytes)
//     }
// }

// pub fn run() -> Result<(), String> {
//     let executable = crate::config::get_pinentry_program();

//     let mut child = std::process::Command::new(executable)
//     // TODO .args(args)
//     // TODO: allow config to contain entire command line
//         .stdin(std::process::Stdio::piped())
//         .stdout(std::process::Stdio::piped())
//         .stderr(std::process::Stdio::inherit())
//         .spawn()
//         .expect("failed to start pinentry {executable}");

//     let mut child_stdin = child.stdin.take().expect("couldn't capture stdin");
//     let mut child_stdout = child.stdout.take().expect("couldn't capture stdout");

//     let handle_requests = std::thread::spawn(move || {
//         let mut stdin = std::io::stdin().lock();
//         // let mut capture_client_requests = Hook {
//         //     source: stdin,
//         //     buffer: Vec::with_capacity(1000),
//         // };
//         std::io::copy(&mut stdin, &mut child_stdin).expect("copying failed");
//     });
//     let handle_responses = std::thread::spawn(move || {
//         let mut stdout = std::io::stdout().lock();
//         // let mut capture_server_responses = Hook {
//         //     source: child_stdout,
//         //     buffer: Vec::with_capacity(1000),
//         // };
//         std::io::copy(&mut child_stdout, &mut stdout).expect("copying failed")
//     });

//     handle_requests.join().expect("handle requests error");
//     handle_responses.join().expect("handle responses error");

//     Ok(())
// }
