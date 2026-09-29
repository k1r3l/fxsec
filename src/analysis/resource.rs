use std::path::{Path, PathBuf};

use full_moon::ast::Ast;

/// Parsed Lua files belonging to one scan target.
///
/// Today a scan root is one resource boundary. Keeping all parsed files here lets rules that need
/// cross-file facts evolve without reparsing or reaching into the workspace layer.
#[derive(Debug)]
pub struct Resource {
    root: PathBuf,
    files: Vec<SourceFile>,
}

impl Resource {
    pub fn new(root: PathBuf, files: Vec<SourceFile>) -> Self {
        Self { root, files }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }
}

#[derive(Debug)]
pub struct SourceFile {
    path: PathBuf,
    ast: Ast,
}

impl SourceFile {
    pub fn new(path: PathBuf, ast: Ast) -> Self {
        Self { path, ast }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ast(&self) -> &Ast {
        &self.ast
    }
}
