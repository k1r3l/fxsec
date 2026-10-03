use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use full_moon::{
    ast::{Ast, Call, Expression, Field, FunctionArgs, FunctionCall, Suffix},
    node::Node,
    visitors::Visitor,
};

use crate::analysis::lua::{constant_string, constant_string_token};

#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
    resources: Vec<Resource>,
}

impl Workspace {
    pub fn new(root: PathBuf, resources: Vec<Resource>) -> Self {
        Self { root, resources }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn resources(&self) -> &[Resource] {
        &self.resources
    }
}

#[derive(Debug)]
pub struct Resource {
    root: PathBuf,
    files: Vec<SourceFile>,
    manifests: Vec<ResourceManifest>,
    file_index: Vec<ResourceFile>,
}

impl Resource {
    pub fn new(root: PathBuf, files: Vec<SourceFile>) -> Self {
        Self {
            root,
            files,
            manifests: Vec::new(),
            file_index: Vec::new(),
        }
    }

    pub fn with_manifests(mut self, manifests: Vec<ResourceManifest>) -> Self {
        self.manifests = manifests;
        self
    }

    pub fn with_file_index(mut self, file_index: Vec<ResourceFile>) -> Self {
        self.file_index = file_index;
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

    pub fn file_index(&self) -> &[ResourceFile] {
        &self.file_index
    }

    pub fn read_file_limited(&self, relative_path: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let file = self
            .file_index
            .iter()
            .find(|file| file.relative_path == relative_path && file.size <= max_bytes as u64)?;
        fs::read(file.path())
            .ok()
            .filter(|contents| contents.len() <= max_bytes)
    }
}

#[derive(Debug)]
pub struct ResourceManifest {
    resource_root: PathBuf,
    path: PathBuf,
    ast: Ast,
    model: ManifestModel,
}

impl ResourceManifest {
    pub fn new(resource_root: PathBuf, path: PathBuf, ast: Ast) -> Self {
        Self {
            resource_root,
            path,
            model: ManifestModel::from_ast(&ast),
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

    pub fn model(&self) -> &ManifestModel {
        &self.model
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceFile {
    path: PathBuf,
    relative_path: String,
    size: u64,
}

impl ResourceFile {
    pub fn new(path: PathBuf, relative_path: String, size: u64) -> Self {
        Self {
            path,
            relative_path,
            size,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ManifestSection {
    Server,
    Client,
    Shared,
    Files,
    UiPage,
    DataFile,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ManifestEntry {
    pub section: ManifestSection,
    pub value: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Clone, Debug, Default)]
pub struct ManifestModel {
    pub server: Vec<ManifestEntry>,
    pub client: Vec<ManifestEntry>,
    pub shared: Vec<ManifestEntry>,
    pub files: Vec<ManifestEntry>,
    pub ui_pages: Vec<ManifestEntry>,
    pub data_files: Vec<ManifestEntry>,
    pub unresolved: Vec<ManifestEntry>,
    pub server_only: bool,
}

pub fn normalize_manifest_path(path: &str) -> String {
    path.trim_start_matches("./").replace('\\', "/")
}

pub fn manifest_glob_matches(pattern: &str, path: &str) -> bool {
    fn matches(
        pattern: &[u8],
        path: &[u8],
        pattern_index: usize,
        path_index: usize,
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(result) = memo.get(&(pattern_index, path_index)) {
            return *result;
        }
        let result = if pattern_index == pattern.len() {
            path_index == path.len()
        } else if pattern[pattern_index] == b'*' {
            if pattern.get(pattern_index + 1) == Some(&b'*') {
                let next = pattern_index + 2;
                if pattern.get(next) == Some(&b'/') {
                    matches(pattern, path, next + 1, path_index, memo)
                        || (path_index < path.len()
                            && matches(pattern, path, pattern_index, path_index + 1, memo))
                } else {
                    (path_index..=path.len())
                        .any(|next_path| matches(pattern, path, next, next_path, memo))
                }
            } else {
                matches(pattern, path, pattern_index + 1, path_index, memo)
                    || (path_index < path.len()
                        && path[path_index] != b'/'
                        && matches(pattern, path, pattern_index, path_index + 1, memo))
            }
        } else {
            path_index < path.len()
                && pattern[pattern_index] == path[path_index]
                && matches(pattern, path, pattern_index + 1, path_index + 1, memo)
        };
        memo.insert((pattern_index, path_index), result);
        result
    }

    matches(
        normalize_manifest_path(pattern).as_bytes(),
        path.as_bytes(),
        0,
        0,
        &mut HashMap::new(),
    )
}

impl ManifestModel {
    fn from_ast(ast: &Ast) -> Self {
        let mut visitor = ManifestVisitor::default();
        visitor.visit_ast(ast);
        visitor.model
    }
}

#[derive(Default)]
struct ManifestVisitor {
    model: ManifestModel,
}

impl Visitor for ManifestVisitor {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Some(name) = static_call_name(call) else {
            return;
        };
        let Some(arguments) = (name == "data_file")
            .then(|| last_call_arguments(call))
            .flatten()
            .or_else(|| first_call_arguments(call))
        else {
            return;
        };

        let section = match name.as_str() {
            "server_script" | "server_scripts" => Some(ManifestSection::Server),
            "client_script" | "client_scripts" => Some(ManifestSection::Client),
            "shared_script" | "shared_scripts" => Some(ManifestSection::Shared),
            "file" | "files" => Some(ManifestSection::Files),
            "ui_page" => Some(ManifestSection::UiPage),
            "data_file" => Some(ManifestSection::DataFile),
            "server_only" => {
                self.model.server_only = true;
                None
            }
            _ => None,
        };
        let Some(section) = section else {
            return;
        };

        match arguments {
            FunctionArgs::String(token) => {
                let position = token.start_position().unwrap_or_default();
                let end_position = token.end_position().unwrap_or_default();
                self.record_entry(
                    section,
                    constant_string_token(token),
                    position.line(),
                    position.character(),
                    end_position.line(),
                    end_position.character(),
                );
            }
            _ => {
                for (index, expression) in manifest_expressions(arguments).into_iter().enumerate() {
                    if section == ManifestSection::DataFile
                        && matches!(arguments, FunctionArgs::Parentheses { .. })
                        && index == 0
                    {
                        continue;
                    }
                    let position = expression.start_position().unwrap_or_default();
                    let end_position = expression.end_position().unwrap_or_default();
                    self.record_entry(
                        section,
                        constant_string(expression),
                        position.line(),
                        position.character(),
                        end_position.line(),
                        end_position.character(),
                    );
                }
            }
        }
    }
}

impl ManifestVisitor {
    fn record_entry(
        &mut self,
        section: ManifestSection,
        value: Option<String>,
        line: usize,
        column: usize,
        end_line: usize,
        end_column: usize,
    ) {
        let Some(value) = value else {
            self.model.unresolved.push(ManifestEntry {
                section,
                value: String::new(),
                line,
                column,
                end_line,
                end_column,
            });
            return;
        };
        let entry = ManifestEntry {
            section,
            value,
            line,
            column,
            end_line,
            end_column,
        };
        if entry.value.is_empty() {
            self.model.unresolved.push(entry);
            return;
        }
        match section {
            ManifestSection::Server => self.model.server.push(entry),
            ManifestSection::Client => self.model.client.push(entry),
            ManifestSection::Shared => self.model.shared.push(entry),
            ManifestSection::Files => self.model.files.push(entry),
            ManifestSection::UiPage => self.model.ui_pages.push(entry),
            ManifestSection::DataFile => self.model.data_files.push(entry),
        }
    }
}

fn static_call_name(call: &FunctionCall) -> Option<String> {
    let full_moon::ast::Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let mut saw_call = false;
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(_)) => saw_call = true,
            _ => return None,
        }
    }
    saw_call.then(|| name.token().to_string())
}

fn first_call_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments),
        Suffix::Call(Call::MethodCall(_)) => None,
        _ => None,
    })
}

fn last_call_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    let mut result = None;
    for suffix in call.suffixes() {
        if let Suffix::Call(Call::AnonymousCall(arguments)) = suffix {
            result = Some(arguments);
        }
    }
    result
}

fn manifest_expressions(arguments: &FunctionArgs) -> Vec<&Expression> {
    match arguments {
        FunctionArgs::String(_) => Vec::new(),
        FunctionArgs::TableConstructor(table) => table
            .fields()
            .into_iter()
            .filter_map(|field| match field {
                Field::NoKey(expression) => Some(expression),
                _ => None,
            })
            .collect(),
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().collect(),
        _ => Vec::new(),
    }
}
