use crate::parse::{format_parse_result, parse_file, ParserFormat};
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct ParseArgs {
    /// File to parse (BOF output or .reg file)
    pub file: PathBuf,
    /// Output as formatted text file
    #[arg(long = "text")]
    pub text: bool,
    /// Output result as text to console
    #[arg(long = "stdout")]
    pub stdout: bool,
    /// Output result as JSON
    #[arg(long = "json")]
    pub json: bool,
    /// Output result as CSV
    #[arg(long = "csv")]
    pub csv: bool,
    /// Filename prefix for writing results
    #[arg(long = "output")]
    pub output: Option<String>,
    /// Input format
    #[arg(long = "format", default_value = "bof", value_parser = ["bof", "reg", "oc2_bof"])]
    pub format: String,
    /// Domain name for output context
    #[arg(long = "domain", default_value = "UNKNOWN")]
    pub domain: String,
    /// CA name for output context
    #[arg(long = "ca", default_value = "UNKNOWN")]
    pub ca: String,
    /// Comma-separated SIDs considered owned for vulnerability assessment
    #[arg(long = "sids", default_value = "")]
    pub sids: String,
    /// Comma-separated template names published in AD
    #[arg(long = "published", default_value = "")]
    pub published: String,
    /// Show only enabled templates
    #[arg(long = "enabled")]
    pub enabled: bool,
    /// Show only vulnerable templates
    #[arg(long = "vulnerable")]
    pub vulnerable: bool,
    /// Hide administrator permissions
    #[arg(long = "hide-admins")]
    pub hide_admins: bool,
    #[arg(long = "neo4j-user")]
    pub neo4j_user: Option<String>,
    #[arg(long = "neo4j-pass")]
    pub neo4j_pass: Option<String>,
    #[arg(long = "neo4j-host", default_value = "localhost")]
    pub neo4j_host: String,
    #[arg(long = "neo4j-port", default_value = "7687")]
    pub neo4j_port: String,
    #[arg(long = "use-owned-sids")]
    pub use_owned_sids: bool,
}

pub fn run(args: ParseArgs) -> Result<()> {
    if !args.file.exists() {
        anyhow::bail!("File not found: {}", args.file.display());
    }
    let format = ParserFormat::parse(&args.format)?;
    let sids: Vec<String> = split_csv(&args.sids);
    let published: Vec<String> = split_csv(&args.published);
    eprintln!("[*] Parsing templates from {}", args.file.display());
    let result = parse_file(&args.file, format, &published, &sids)?;
    eprintln!("[*] Parsed {} template(s)", result.templates.len());

    let text = format_parse_result(&result, args.vulnerable);
    if args.json {
        let labels: Vec<_> = result
            .templates
            .iter()
            .map(|(t, a)| {
                serde_json::json!({
                    "name": t.name,
                    "vulnerabilities": a.labels(),
                    "details": a.issues,
                })
            })
            .collect();
        let js = serde_json::to_string_pretty(&labels).unwrap();
        if let Some(prefix) = &args.output {
            std::fs::write(format!("{prefix}_Certipy.json"), &js)?;
            eprintln!("[*] Wrote JSON output to {prefix}_Certipy.json");
        } else {
            println!("{js}");
        }
        return Ok(());
    }

    if args.stdout || (!args.text && args.output.is_none()) {
        print!("{text}");
    }
    if args.text || args.output.is_some() {
        let prefix = args
            .output
            .clone()
            .unwrap_or_else(|| chrono::Local::now().format("%Y%m%d%H%M%S").to_string());
        let path = format!("{prefix}_Certipy.txt");
        std::fs::write(&path, &text)?;
        eprintln!("[*] Wrote text output to {path}");
    }
    let _ = (args.enabled, args.hide_admins, args.csv);
    Ok(())
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}
