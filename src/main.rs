use std::process::ExitCode;

fn main() -> ExitCode {
    // Keeps freed password-hashing buffers from staying resident; a fixed threshold turns off glibc's growing one.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: no other thread exists yet, and `mallopt` takes two integers.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1024 * 1024);
    }
    run()
}

#[tokio::main]
async fn run() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match forseti::run_cli().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}
