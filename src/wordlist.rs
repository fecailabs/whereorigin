use anyhow::Result;
use std::collections::BTreeSet;
use std::path::Path;

const BUILTIN: &str = include_str!("../assets/wordlist.txt");

pub fn load(paths: &[impl AsRef<Path>]) -> Result<Vec<String>> {
    let mut words: BTreeSet<String> = BTreeSet::new();
    if paths.is_empty() {
        collect(BUILTIN, &mut words);
    } else {
        for path in paths {
            let text = std::fs::read_to_string(path.as_ref())?;
            collect(&text, &mut words);
        }
    }
    Ok(words.into_iter().collect())
}

fn collect(text: &str, words: &mut BTreeSet<String>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        words.insert(trimmed.to_ascii_lowercase());
    }
}
