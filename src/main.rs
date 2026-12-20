use std::io::IsTerminal;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("global_egress=info,arti_client=warn,tor_circmgr=warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match global_egress::cli::run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            if msg != "help requested" {
                eprintln!("error: {msg}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}
