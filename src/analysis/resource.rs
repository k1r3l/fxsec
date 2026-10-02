use std::path::{Path, PathBuf};

use full_moon::ast::Ast;

#[derive(Debug)]
pub struct Resource {
    root: PathBuf,
    files: Vec<SourceFile>,
    manifests: Vec<ResourceManifest>,
}

impl Resource {
    pub fn new(root: PathBuf, files: Vec<SourceFile>) -> Self {
        Self {
            root,
            files,
            manifests: Vec::new(),
        }
    }

    pub fn with_manifests(mut self, manifests: Vec<ResourceManifest>) -> Self {
        self.manifests = manifests;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }

    pub fn manifests(&self) -> &[ResourceManifest] {
        &self.manifests
    }
}

#[derive(Debug)]
pub struct ResourceManifest {
    resource_root: PathBuf,
    path: PathBuf,
    ast: Ast,
}

impl ResourceManifest {
    pub fn new(resource_root: PathBuf, path: PathBuf, ast: Ast) -> Self {
        Self {
            resource_root,
            path,
            ast,
        }
    }

    pub fn resource_root(&self) -> &Path {
        &self.resource_root
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn ast(&self) -> &Ast {
        &self.ast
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
