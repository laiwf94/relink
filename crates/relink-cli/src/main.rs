//! `relink-cli`: see `relink-cli --help` and docs/DESIGN.md, "The command line".

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let env = relink_cli::Env::process();
    let code = rt.block_on(relink_cli::run(
        &argv,
        &env,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    ));
    std::process::exit(code);
}
