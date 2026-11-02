use std::collections::HashSet;

use crate::analysis::{
    ExecutionSide, Resource, SourceFile,
    resource::{manifest_glob_matches, normalize_manifest_path},
};

pub(super) fn ordered_server_sources(resource: &Resource) -> Vec<&SourceFile> {
    let mut candidates = resource
        .files()
        .iter()
        .filter(|source| {
            matches!(
                source.execution_side(),
                ExecutionSide::Server | ExecutionSide::Shared
            )
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| left.path().cmp(right.path()));

    let mut entries = resource
        .manifests()
        .iter()
        .enumerate()
        .flat_map(|(manifest_index, manifest)| {
            manifest
                .model()
                .server
                .iter()
                .chain(manifest.model().shared.iter())
                .map(move |entry| (manifest_index, entry))
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|(manifest_index, entry)| (*manifest_index, entry.line, entry.column));

    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for (_, entry) in entries {
        if entry.value.starts_with('@') || entry.value.contains("://") {
            continue;
        }
        for source in &candidates {
            let Ok(relative) = source.path().strip_prefix(resource.root()) else {
                continue;
            };
            let relative = normalize_manifest_path(&relative.to_string_lossy());
            if manifest_glob_matches(&entry.value, &relative)
                && seen.insert(source.path().to_path_buf())
            {
                ordered.push(*source);
            }
        }
    }
    ordered.extend(
        candidates
            .into_iter()
            .filter(|source| seen.insert(source.path().to_path_buf())),
    );
    ordered
}
