use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "whereorigin",
    version,
    about = "Discover the real origin IP addresses hidden behind CDN, WAF and anti-DDoS layers.",
    long_about = None
)]
pub struct Cli {
    #[arg(value_name = "DOMAIN")]
    pub domain: Option<String>,

    #[arg(short, long = "wordlist", value_name = "FILE")]
    pub wordlist: Vec<PathBuf>,

    #[arg(short, long, default_value_t = 50)]
    pub concurrency: usize,

    #[arg(short, long, default_value_t = 0.0, value_name = "PER_SEC")]
    pub rate: f64,

    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    #[arg(short, long, value_enum, default_value_t = Format::Normal)]
    pub format: Format,

    #[arg(short, long = "service", value_name = "PROVIDER")]
    pub service: Vec<String>,

    #[arg(long)]
    pub list_services: bool,

    #[arg(short, long)]
    pub verbose: bool,

    #[arg(short, long)]
    pub quiet: bool,

    #[arg(long, default_value_t = 10, value_name = "SECS")]
    pub timeout: u64,

    #[arg(long)]
    pub origin: bool,

    #[arg(long)]
    pub active: bool,

    #[arg(long = "module", value_enum, value_name = "MODULE")]
    pub module: Vec<Module>,

    #[arg(long, default_value_t = 40, value_name = "N")]
    pub active_concurrency: usize,

    #[arg(long, default_value_t = 5, value_name = "SECS")]
    pub active_timeout: u64,

    #[arg(long)]
    pub sample: bool,

    #[arg(long)]
    pub no_api: bool,

    #[arg(long, value_name = "FILE")]
    pub keyfile: Option<PathBuf>,

    #[arg(long, value_name = "FILE")]
    pub crimeflare: Option<PathBuf>,

    #[arg(long = "resolver", value_name = "IP")]
    pub resolvers: Vec<std::net::IpAddr>,

    #[arg(long, value_enum, value_name = "FORMAT")]
    pub report: Option<ReportFormat>,

    #[arg(long, value_name = "FILE")]
    pub report_output: Option<PathBuf>,

    #[arg(long)]
    pub no_color: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Normal,
    Json,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Txt,
    Md,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Module {
    Asn,
    Cloud,
    Body,
    Fofa,
    Shodan,
    Censys,
    Netlas,
    Criminalip,
    Zoomeye,
}

impl Module {
    pub fn key(self) -> &'static str {
        match self {
            Module::Asn => "asn",
            Module::Cloud => "cloud",
            Module::Body => "body",
            Module::Fofa => "fofa",
            Module::Shodan => "shodan",
            Module::Censys => "censys",
            Module::Netlas => "netlas",
            Module::Criminalip => "criminalip",
            Module::Zoomeye => "zoomeye",
        }
    }
}
