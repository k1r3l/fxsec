use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use walkdir::WalkDir;

use crate::parse::{ParseOutcome, parse_source};

pub struct FileError {
    pub path: PathBuf,
    pub errors: Vec<String>,
}

pub struct Summary {
    pub total: usize,
    pub ok: usize,
    pub failed: Vec<FileError>,
}

pub fn run(root: &Path) -> Result<Summary> {
    if !root.exists() {
        bail!("la ruta no existe: {}", root.display());
    }

    let mut summary = Summary {
        total: 0,
        ok: 0,
        failed: Vec::new(),
    };

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| e.file_name() != "node_modules" && e.file_name() != ".git")
        .filter_map(Result::ok);

    for entry in walker {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("lua") {
            continue;
        }
        summary.total += 1;

        let bytes = fs::read(path)?;
        let code = String::from_utf8_lossy(&bytes);
        match parse_source(&code) {
            ParseOutcome::Ok => summary.ok += 1,
            ParseOutcome::WithErrors(errors) => {
                summary.failed.push(FileError {
                    path: path.to_path_buf(),
                    errors,
                });
            }
        }
    }
    Ok(summary)
}
