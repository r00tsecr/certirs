use anyhow::Context;
use certipy::banner;
use certipy::commands::{
    account, auth, ca, cert, find, forge, parse, relay, req, shadow, template,
};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "certipy",
    version,
    about = "Active Directory Certificate Services enumeration and abuse",
    long_about = None,
    disable_help_subcommand = true
)]
struct Cli {
    /// Enable debug logging
    #[arg(long = "debug", global = true)]
    debug: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Manage user and machine accounts
    Account(account::AccountArgs),
    /// Authenticate using certificates
    Auth(auth::AuthArgs),
    /// Manage CA and certificates
    Ca(ca::CaArgs),
    /// Manage certificates and private keys
    Cert(cert::CertArgs),
    /// Enumerate AD CS
    Find(find::FindArgs),
    /// Offline enumerate AD CS based on registry data
    Parse(parse::ParseArgs),
    /// Create Golden Certificates or self-signed certificates
    Forge(forge::ForgeArgs),
    /// NTLM Relay to AD CS HTTP Endpoints
    Relay(relay::RelayArgs),
    /// Request certificates
    Req(req::ReqArgs),
    /// Abuse Shadow Credentials for account takeover
    Shadow(shadow::ShadowArgs),
    /// Manage certificate templates
    Template(template::TemplateArgs),
}

fn main() {
    eprint!("{}", banner());
    if let Err(e) = run() {
        eprintln!("[-] Got error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Account(args) => account::run(args).context("account")?,
        Commands::Auth(args) => auth::run(args).context("auth")?,
        Commands::Ca(args) => ca::run(args).context("ca")?,
        Commands::Cert(args) => cert::run(args).context("cert")?,
        Commands::Find(args) => find::run(args).context("find")?,
        Commands::Parse(args) => parse::run(args).context("parse")?,
        Commands::Forge(args) => forge::run(args).context("forge")?,
        Commands::Relay(args) => relay::run(args).context("relay")?,
        Commands::Req(args) => req::run(args).context("req")?,
        Commands::Shadow(args) => shadow::run(args).context("shadow")?,
        Commands::Template(args) => template::run(args).context("template")?,
    }
    Ok(())
}
