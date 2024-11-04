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

pub fn run() -> Result<(), String> {
    let executable = crate::config::get_pinentry_program();

    let mut child = std::process::Command::new(executable)
    // TODO .args(args)
    // TODO: allow config to contain entire command line
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("failed to start pinentry {executable}");

    let mut child_stdin = child.stdin.take().expect("couldn't capture stdin");
    let mut child_stdout = child.stdout.take().expect("couldn't capture stdout");

    let handle_requests = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        // let mut capture_client_requests = Hook {
        //     source: stdin,
        //     buffer: Vec::with_capacity(1000),
        // };
        std::io::copy(&mut stdin, &mut child_stdin).expect("copying failed");
    });
    let handle_responses = std::thread::spawn(move || {
        let mut stdout = std::io::stdout().lock();
        // let mut capture_server_responses = Hook {
        //     source: child_stdout,
        //     buffer: Vec::with_capacity(1000),
        // };
        std::io::copy(&mut child_stdout, &mut stdout).expect("copying failed")
    });

    handle_requests.join().expect("handle requests error");
    handle_responses.join().expect("handle responses error");

    Ok(())
}
