//! Policies: scan settings, cooldown contracts and framework contracts,
//! loaded from the bundled profiles in `policies/` and from user files.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

mod contracts;
mod names;
#[cfg(test)]
mod tests;

use contracts::insert_contract;
pub use contracts::{
    CallbackSignature, CallbackSpec, CheckArguments, ClampArguments, ClampSpec, ClientReplySpec,
    CooldownSpec, CoreObjectSpec, CountArguments, CountSelector, DeferredCallbackSpec,
    InventoryCheckSpec, InventoryCountSpec, PermissionArguments, PermissionCheckSpec,
    PlayerMethodSpec, SensitiveColumnsSpec, ServerConfigSpec, SinkArguments, SinkKind, SinkSpec,
    SqlArguments, SqlQuerySpec, SqlTransactionArguments, SqlTransactionSpec,
};
use names::{valid_exclusion, valid_player_field, valid_resource, valid_state_key, valid_target};

const POLICY_VERSION: u32 = 2;
const MAX_COOLDOWNS: usize = 128;
const MAX_EXCLUSIONS: usize = 128;
const MAX_FRAMEWORK_CONTRACTS: usize = 256;
const MAX_SERVER_CONFIG_ROOTS: usize = 128;

#[derive(Clone, Debug)]
pub struct Policy {
    scan: ScanPolicy,
    cooldowns: Vec<CooldownSpec>,
    callbacks: Vec<CallbackSpec>,
    client_replies: Vec<ClientReplySpec>,
    clamps: Vec<ClampSpec>,
    player_lookups: Vec<String>,
    sinks: Vec<SinkSpec>,
    player_methods: Vec<PlayerMethodSpec>,
    core_objects: Vec<CoreObjectSpec>,
    player_job_fields: Vec<String>,
    player_group_fields: Vec<String>,
    permission_checks: Vec<PermissionCheckSpec>,
    server_config: Vec<ServerConfigSpec>,
    sql_queries: Vec<SqlQuerySpec>,
    sql_transactions: Vec<SqlTransactionSpec>,
    sensitive_columns: Vec<SensitiveColumnsSpec>,
    inventory_counts: Vec<InventoryCountSpec>,
    inventory_checks: Vec<InventoryCheckSpec>,
    deferred_callbacks: Vec<DeferredCallbackSpec>,
    yielding_calls: Vec<String>,
    sensitive_state_keys: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let mut policy = Self {
            scan: ScanPolicy::default(),
            cooldowns: Vec::new(),
            callbacks: Vec::new(),
            client_replies: Vec::new(),
            clamps: Vec::new(),
            player_lookups: Vec::new(),
            sinks: Vec::new(),
            player_methods: Vec::new(),
            core_objects: Vec::new(),
            player_job_fields: Vec::new(),
            player_group_fields: Vec::new(),
            permission_checks: Vec::new(),
            server_config: Vec::new(),
            sql_queries: Vec::new(),
            sql_transactions: Vec::new(),
            sensitive_columns: Vec::new(),
            inventory_counts: Vec::new(),
            inventory_checks: Vec::new(),
            deferred_callbacks: Vec::new(),
            yielding_calls: Vec::new(),
            sensitive_state_keys: Vec::new(),
        };
        for contents in [
            include_str!("../../policies/conventions.json"),
            include_str!("../../policies/ox_lib.json"),
            include_str!("../../policies/qbcore.json"),
            include_str!("../../policies/qbox.json"),
            include_str!("../../policies/ox_inventory.json"),
            include_str!("../../policies/qb_inventory.json"),
            include_str!("../../policies/esx.json"),
            include_str!("../../policies/oxmysql.json"),
        ] {
            let builtin = Policy::parse_document(contents).expect("bundled policy must parse");
            policy.merge(builtin).expect("bundled policy must validate");
        }
        policy
    }
}

#[derive(Clone, Debug)]
pub struct ScanPolicy {
    excluded_directories: Vec<PathBuf>,
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            excluded_directories: vec![PathBuf::from(".git")],
        }
    }
}

impl ScanPolicy {
    pub fn is_excluded(&self, root: &Path, path: &Path) -> bool {
        path.strip_prefix(root).ok().is_some_and(|relative| {
            self.excluded_directories
                .iter()
                .any(|excluded| relative == excluded)
        })
    }

    pub fn excluded_directories(&self) -> &[PathBuf] {
        &self.excluded_directories
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameworkDocument {
    id: String,
    #[serde(default)]
    callbacks: Vec<CallbackSpec>,
    #[serde(default)]
    client_replies: Vec<ClientReplySpec>,
    #[serde(default)]
    clamps: Vec<ClampSpec>,
    #[serde(default)]
    player_lookups: Vec<String>,
    #[serde(default)]
    sinks: Vec<SinkSpec>,
    #[serde(default)]
    player_methods: Vec<PlayerMethodSpec>,
    #[serde(default)]
    core_objects: Vec<CoreObjectSpec>,
    #[serde(default)]
    player_job_fields: Vec<String>,
    #[serde(default)]
    player_group_fields: Vec<String>,
    #[serde(default)]
    permission_checks: Vec<PermissionCheckSpec>,
    #[serde(default)]
    sql_queries: Vec<SqlQuerySpec>,
    #[serde(default)]
    sql_transactions: Vec<SqlTransactionSpec>,
    #[serde(default)]
    sensitive_columns: Vec<SensitiveColumnsSpec>,
    #[serde(default)]
    inventory_counts: Vec<InventoryCountSpec>,
    #[serde(default)]
    inventory_checks: Vec<InventoryCheckSpec>,
    #[serde(default)]
    deferred_callbacks: Vec<DeferredCallbackSpec>,
    #[serde(default)]
    yielding_calls: Vec<String>,
    #[serde(default)]
    sensitive_state_keys: Vec<String>,
}

impl FrameworkDocument {
    fn contract_count(&self) -> usize {
        self.callbacks.len()
            + self.player_lookups.len()
            + self.client_replies.len()
            + self.clamps.len()
            + self.sinks.len()
            + self.player_methods.len()
            + self.core_objects.len()
            + self.player_job_fields.len()
            + self.player_group_fields.len()
            + self.permission_checks.len()
            + self.sql_queries.len()
            + self.sql_transactions.len()
            + self.sensitive_columns.len()
            + self.inventory_counts.len()
            + self.inventory_checks.len()
            + self.deferred_callbacks.len()
            + self.yielding_calls.len()
            + self.sensitive_state_keys.len()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    #[serde(default)]
    scan: ScanDocument,
    #[serde(default)]
    cooldowns: Vec<CooldownSpec>,
    #[serde(default)]
    server_config: Vec<ServerConfigSpec>,
    #[serde(default)]
    frameworks: Vec<FrameworkDocument>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanDocument {
    #[serde(default)]
    exclude_directories: Vec<String>,
}

impl Policy {
    pub fn from_arguments(values: &[String]) -> Result<Self> {
        let mut policy = Self::default();
        for value in values {
            let document = if value.trim_start().starts_with('{') {
                Self::parse_document(value)
                    .context("invalid inline policy; check shell quoting or use a JSON file")?
            } else {
                let path = Path::new(value);
                let contents = fs::read_to_string(path)
                    .with_context(|| format!("failed to read policy `{}`", path.display()))?;
                Self::parse_document(&contents)
                    .with_context(|| format!("invalid policy `{}`", path.display()))?
            };
            policy.merge(document)?;
        }
        Ok(policy)
    }

    pub fn parse(contents: &str) -> Result<Self> {
        let mut policy = Self::default();
        policy.merge(Self::parse_document(contents)?)?;
        Ok(policy)
    }

    fn parse_document(contents: &str) -> Result<PolicyDocument> {
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
        let document: PolicyDocument =
            serde_json::from_str(contents).context("invalid JSON policy")?;
        if document.version != POLICY_VERSION {
            bail!(
                "unsupported policy version {}; expected {} (migrate cooldown policies to version 2)",
                document.version,
                POLICY_VERSION
            );
        }
        Ok(document)
    }

    /// Adds a policy document to this policy. Either the whole document is
    /// added or, on any error, the policy is left unchanged.
    fn merge(&mut self, document: PolicyDocument) -> Result<()> {
        self.check_limits(&document)?;
        let mut next = self.clone();
        for spec in document.server_config {
            spec.validate()?;
            if !next.server_config.contains(&spec) {
                next.server_config.push(spec);
            }
        }
        next.merge_cooldowns(document.cooldowns)?;
        next.merge_exclusions(&document.scan.exclude_directories)?;
        for framework in document.frameworks {
            next.merge_framework(framework)?;
        }
        next.check_contract_consistency()?;
        *self = next;
        Ok(())
    }

    /// Rejects a document that would take the policy past its size limits.
    fn check_limits(&self, document: &PolicyDocument) -> Result<()> {
        if self.cooldowns.len() + document.cooldowns.len() > MAX_COOLDOWNS {
            bail!("policy has more than {MAX_COOLDOWNS} cooldown entries");
        }
        if self.scan.excluded_directories.len() + document.scan.exclude_directories.len()
            > MAX_EXCLUSIONS
        {
            bail!("policy has more than {MAX_EXCLUSIONS} excluded directories");
        }
        let added_contracts = document
            .frameworks
            .iter()
            .map(FrameworkDocument::contract_count)
            .sum::<usize>();
        if self.contract_count() + added_contracts > MAX_FRAMEWORK_CONTRACTS {
            bail!("policy has more than {MAX_FRAMEWORK_CONTRACTS} framework contracts");
        }
        if self.server_config.len() + document.server_config.len() > MAX_SERVER_CONFIG_ROOTS {
            bail!("policy has more than {MAX_SERVER_CONFIG_ROOTS} server configuration roots");
        }
        Ok(())
    }

    fn contract_count(&self) -> usize {
        self.callbacks.len()
            + self.player_lookups.len()
            + self.client_replies.len()
            + self.clamps.len()
            + self.sinks.len()
            + self.player_methods.len()
            + self.core_objects.len()
            + self.player_job_fields.len()
            + self.player_group_fields.len()
            + self.permission_checks.len()
            + self.sql_queries.len()
            + self.sql_transactions.len()
            + self.sensitive_columns.len()
            + self.inventory_counts.len()
            + self.inventory_checks.len()
            + self.deferred_callbacks.len()
            + self.yielding_calls.len()
            + self.sensitive_state_keys.len()
    }

    /// Adds cooldowns. A resource may use each check and each arm target in
    /// only one cooldown.
    fn merge_cooldowns(&mut self, cooldowns: Vec<CooldownSpec>) -> Result<()> {
        for spec in cooldowns {
            spec.validate()?;
            if self.cooldowns.iter().any(|known| {
                known.resource == spec.resource
                    && (known.check == spec.check || known.arm == spec.arm)
            }) {
                bail!("duplicate cooldown target for resource `{}`", spec.resource);
            }
            self.cooldowns.push(spec);
        }
        Ok(())
    }

    fn merge_exclusions(&mut self, values: &[String]) -> Result<()> {
        for value in values {
            let path = valid_exclusion(value)?;
            if self.scan.excluded_directories.contains(&path) {
                bail!("duplicate excluded directory `{value}`");
            }
            self.scan.excluded_directories.push(path);
        }
        Ok(())
    }

    fn merge_framework(&mut self, framework: FrameworkDocument) -> Result<()> {
        if !valid_resource(&framework.id) {
            bail!("invalid framework id `{}`", framework.id);
        }
        for callback in framework.callbacks {
            insert_contract(&mut self.callbacks, callback)?;
        }
        for clamp in framework.clamps {
            insert_contract(&mut self.clamps, clamp)?;
        }
        for reply in framework.client_replies {
            insert_contract(&mut self.client_replies, reply)?;
        }
        for target in framework.player_lookups {
            if !valid_target(&target) {
                bail!("invalid player lookup target `{target}`");
            }
            if !self.player_lookups.contains(&target) {
                self.player_lookups.push(target);
            }
        }
        for sink in framework.sinks {
            insert_contract(&mut self.sinks, sink)?;
        }
        for method in framework.player_methods {
            insert_contract(&mut self.player_methods, method)?;
        }
        for core in framework.core_objects {
            insert_contract(&mut self.core_objects, core)?;
        }
        for field in framework.player_job_fields {
            if !valid_player_field(&field) {
                bail!("invalid player job field `{field}`");
            }
            if !self.player_job_fields.contains(&field) {
                self.player_job_fields.push(field);
            }
        }
        for field in framework.player_group_fields {
            if !valid_player_field(&field) {
                bail!("invalid player group field `{field}`");
            }
            if !self.player_group_fields.contains(&field) {
                self.player_group_fields.push(field);
            }
        }
        for check in framework.permission_checks {
            insert_contract(&mut self.permission_checks, check)?;
        }
        for query in framework.sql_queries {
            insert_contract(&mut self.sql_queries, query)?;
        }
        for transaction in framework.sql_transactions {
            insert_contract(&mut self.sql_transactions, transaction)?;
        }
        for columns in framework.sensitive_columns {
            insert_contract(&mut self.sensitive_columns, columns)?;
        }
        for count in framework.inventory_counts {
            insert_contract(&mut self.inventory_counts, count)?;
        }
        for check in framework.inventory_checks {
            insert_contract(&mut self.inventory_checks, check)?;
        }
        for deferred in framework.deferred_callbacks {
            insert_contract(&mut self.deferred_callbacks, deferred)?;
        }
        for target in framework.yielding_calls {
            if !valid_target(&target) {
                bail!("invalid yielding call target `{target}`");
            }
            if !self.yielding_calls.contains(&target) {
                self.yielding_calls.push(target);
            }
        }
        for key in framework.sensitive_state_keys {
            if !valid_state_key(&key) {
                bail!("invalid sensitive state key `{key}`");
            }
            if !self.sensitive_state_keys.contains(&key) {
                self.sensitive_state_keys.push(key);
            }
        }
        Ok(())
    }

    /// Checks that hold across contract kinds: scoped inventory checks name
    /// declared lookups, a player field is not both a job and a group, and a
    /// call target has a single role.
    fn check_contract_consistency(&self) -> Result<()> {
        if let Some(lookup) = self
            .inventory_checks
            .iter()
            .flat_map(|check| &check.lookups)
            .find(|lookup| !self.player_lookups.contains(lookup))
        {
            bail!("inventory check lookup `{lookup}` is not a declared player lookup");
        }
        if let Some(field) = self
            .player_group_fields
            .iter()
            .find(|field| self.player_job_fields.contains(field))
        {
            bail!("player field `{field}` cannot be both a job field and a group field");
        }
        let mut targets = HashSet::new();
        for target in self
            .callbacks
            .iter()
            .map(|spec| spec.target.as_str())
            .chain(self.player_lookups.iter().map(String::as_str))
            .chain(self.client_replies.iter().map(|spec| spec.target.as_str()))
            .chain(self.clamps.iter().map(|spec| spec.target.as_str()))
            .chain(self.sinks.iter().map(|spec| spec.target.as_str()))
            .chain(
                self.permission_checks
                    .iter()
                    .map(|spec| spec.target.as_str()),
            )
            .chain(self.sql_queries.iter().map(|spec| spec.target.as_str()))
            .chain(
                self.sql_transactions
                    .iter()
                    .map(|spec| spec.target.as_str()),
            )
            .chain(
                self.inventory_counts
                    .iter()
                    .filter_map(|spec| spec.site.target()),
            )
            .chain(
                self.inventory_checks
                    .iter()
                    .filter_map(|spec| spec.site.target()),
            )
            .chain(
                self.deferred_callbacks
                    .iter()
                    .map(|spec| spec.target.as_str()),
            )
        {
            if !targets.insert(target) {
                bail!("framework target `{target}` has conflicting roles");
            }
        }
        Ok(())
    }

    pub fn scan(&self) -> &ScanPolicy {
        &self.scan
    }
    pub fn cooldowns(&self) -> &[CooldownSpec] {
        &self.cooldowns
    }
    pub fn callbacks(&self) -> &[CallbackSpec] {
        &self.callbacks
    }
    pub fn core_objects(&self) -> &[CoreObjectSpec] {
        &self.core_objects
    }
    /// Whether `name` is a server configuration root for `resource`.
    pub fn is_server_config_root(&self, name: &str, resource: &str) -> bool {
        self.server_config.iter().any(|spec| {
            spec.root == name
                && spec
                    .resource
                    .as_deref()
                    .is_none_or(|scoped| scoped == resource)
        })
    }
    /// The count contract of a function target.
    pub fn inventory_count(&self, target: &str) -> Option<&InventoryCountSpec> {
        self.inventory_counts
            .iter()
            .find(|known| known.site.target() == Some(target))
    }
    /// Resolves a `receiver.method` count call on a player object, like
    /// `player_method`.
    pub fn inventory_count_method<'t>(
        &self,
        target: &'t str,
    ) -> Option<(&'t str, &InventoryCountSpec)> {
        self.inventory_counts
            .iter()
            .filter_map(|known| {
                let method = known.site.method()?;
                let receiver = target.strip_suffix(method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| known.site.key().len())
    }
    /// The check contract of a function target.
    pub fn inventory_check(&self, target: &str) -> Option<&InventoryCheckSpec> {
        self.inventory_checks
            .iter()
            .find(|known| known.site.target() == Some(target))
    }
    /// Resolves a `receiver.method` check call on a player object, like
    /// `player_method`, for a player returned by `lookup`. Among methods of
    /// the same length, a contract scoped to `lookup` wins over an unscoped
    /// one; a contract scoped to other lookups does not apply.
    pub fn inventory_check_method<'t>(
        &self,
        target: &'t str,
        lookup: Option<&str>,
    ) -> Option<(&'t str, &InventoryCheckSpec)> {
        self.inventory_checks
            .iter()
            .filter(|known| {
                known.lookups.is_empty()
                    || lookup
                        .is_some_and(|lookup| known.lookups.iter().any(|known| known == lookup))
            })
            .filter_map(|known| {
                let method = known.site.method()?;
                let receiver = target.strip_suffix(method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| (known.site.key().len(), !known.lookups.is_empty()))
    }
    /// Whether a policy declares `column` of `table` sensitive, ignoring
    /// case as SQL does.
    pub fn is_sensitive_column(&self, table: &str, column: &str) -> bool {
        self.sensitive_columns.iter().any(|spec| {
            spec.table.eq_ignore_ascii_case(table)
                && spec
                    .columns
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(column))
        })
    }
    /// Whether a policy declares that `column` of `table` names the player
    /// a row belongs to, ignoring case as SQL does.
    pub fn is_owner_column(&self, table: &str, column: &str) -> bool {
        self.sensitive_columns.iter().any(|spec| {
            spec.table.eq_ignore_ascii_case(table)
                && spec
                    .owner_columns
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(column))
        })
    }
    pub fn sql_transaction(&self, target: &str) -> Option<&SqlTransactionSpec> {
        self.sql_transactions
            .iter()
            .find(|known| known.target == target)
    }
    pub fn sql_query(&self, target: &str) -> Option<&SqlQuerySpec> {
        self.sql_queries.iter().find(|known| known.target == target)
    }
    pub fn permission_check(&self, target: &str) -> Option<&PermissionCheckSpec> {
        self.permission_checks
            .iter()
            .find(|known| known.target == target)
    }
    /// Field paths below a player object that hold the player's job name.
    /// A segment ending in `()` is a getter called without arguments.
    pub fn player_job_fields(&self) -> &[String] {
        &self.player_job_fields
    }
    /// Field paths below a player object that hold the player's permission
    /// group, such as ESX `getGroup()`. A segment ending in `()` is a getter
    /// called without arguments.
    pub fn player_group_fields(&self) -> &[String] {
        &self.player_group_fields
    }
    /// Whether a contract names one of a resource's exports, a target
    /// `exports.<resource>.<name>`.
    pub fn describes_export_resource(&self, resource: &str) -> bool {
        self.describes_prefix(&format!("exports.{resource}."))
    }

    /// Whether a contract names a target below a table, such as
    /// `QBCore.Functions.GetPlayer` below `QBCore`.
    pub fn describes_table(&self, root: &str) -> bool {
        self.describes_prefix(&format!("{root}."))
    }

    fn describes_prefix(&self, prefix: &str) -> bool {
        self.sinks
            .iter()
            .map(|known| known.target.as_str())
            .chain(self.callbacks.iter().map(|known| known.target.as_str()))
            .chain(
                self.client_replies
                    .iter()
                    .map(|known| known.target.as_str()),
            )
            .chain(self.player_lookups.iter().map(String::as_str))
            .chain(self.clamps.iter().map(|known| known.target.as_str()))
            .chain(
                self.permission_checks
                    .iter()
                    .map(|known| known.target.as_str()),
            )
            .chain(self.sql_queries.iter().map(|known| known.target.as_str()))
            .chain(
                self.sql_transactions
                    .iter()
                    .map(|known| known.target.as_str()),
            )
            .chain(
                self.inventory_counts
                    .iter()
                    .filter_map(|known| known.site.target()),
            )
            .chain(
                self.inventory_checks
                    .iter()
                    .filter_map(|known| known.site.target()),
            )
            .chain(
                self.core_objects
                    .iter()
                    .filter_map(|known| known.source.factory()),
            )
            .chain(
                self.deferred_callbacks
                    .iter()
                    .map(|known| known.target.as_str()),
            )
            .chain(self.yielding_calls.iter().map(String::as_str))
            .chain(
                self.cooldowns
                    .iter()
                    .flat_map(|known| [known.check.as_str(), known.arm.as_str()]),
            )
            .any(|target| target.starts_with(prefix))
    }
    /// The contract of a function that clamps a value to a range.
    pub fn clamp(&self, target: &str) -> Option<&ClampSpec> {
        self.clamps.iter().find(|known| known.target == target)
    }
    /// The contract of a call that runs a function it is passed later,
    /// after the calling code has moved on, as a timer does.
    pub fn deferred_callback(&self, target: &str) -> Option<&DeferredCallbackSpec> {
        self.deferred_callbacks
            .iter()
            .find(|known| known.target == target)
    }
    /// Whether a call to `target` may suspend the calling code until
    /// something else happens, as `Wait` does.
    pub fn is_yielding_call(&self, target: &str) -> bool {
        self.yielding_calls.iter().any(|known| known == target)
    }
    /// Whether a policy declares that other scripts trust the state bag key
    /// `key` as server state.
    pub fn is_sensitive_state_key(&self, key: &str) -> bool {
        self.sensitive_state_keys.iter().any(|known| known == key)
    }
    /// The contract of a call that asks a client for a reply.
    pub fn client_reply(&self, target: &str) -> Option<&ClientReplySpec> {
        self.client_replies
            .iter()
            .find(|known| known.target == target)
    }
    pub fn is_player_lookup(&self, target: &str) -> bool {
        self.player_lookups.iter().any(|known| known == target)
    }
    pub fn sink(&self, target: &str) -> Option<&SinkSpec> {
        self.sinks.iter().find(|known| known.target == target)
    }
    /// Resolves a `receiver.method` call target, where the method is the
    /// longest configured path that ends the target and the receiver is the
    /// non-empty path before it.
    pub fn player_method<'t>(&self, target: &'t str) -> Option<(&'t str, &PlayerMethodSpec)> {
        self.player_methods
            .iter()
            .filter_map(|known| {
                let receiver = target.strip_suffix(&known.method)?.strip_suffix('.')?;
                (!receiver.is_empty()).then_some((receiver, known))
            })
            .max_by_key(|(_, known)| known.method.len())
    }
}
