use owo_colors::OwoColorize;

const ART: &str = r#"           __                              _       _
 _      __/ /_  ___  ________  ____  _____(_)___ _(_)___
| | /| / / __ \/ _ \/ ___/ _ \/ __ \/ ___/ / __ `/ / __ \
| |/ |/ / / / /  __/ /  /  __/ /_/ / /  / / /_/ / / / / /
|__/|__/_/ /_/\___/_/   \___/\____/_/  /_/\__, /_/_/ /_/
                                         /____/"#;

pub fn render(color: bool) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let tagline = "github.com/fecailabs";
    if color {
        let mut out = String::new();
        out.push('\n');
        out.push_str(&ART.cyan().bold().to_string());
        out.push_str(&format!("  {}\n", format!("v{version}").bright_black()));
        out.push_str(&format!("\n\t\t{}\n", tagline.bright_black()));
        out
    } else {
        format!("\n{ART}  v{version}\n\n\t\t{tagline}\n")
    }
}
