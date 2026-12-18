use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

use super::Policy;

static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn one_document_and_split_documents_have_the_same_result() {
    let combined = Policy::parse(r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]},"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}],"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#).unwrap();
    let split = Policy::from_arguments(&[
        r#"{"version":2,"scan":{"exclude_directories":["vendor/cache"]}}"#.into(),
        r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#.into(),
        r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
    ]).unwrap();
    assert_eq!(combined.cooldowns().len(), split.cooldowns().len());
    assert_eq!(combined.callbacks(), split.callbacks());
    assert_eq!(
        combined.scan().excluded_directories(),
        split.scan().excluded_directories()
    );
}

#[test]
fn rejects_old_versions_conflicts_and_unsafe_paths() {
    for json in [
        r#"{"version":1,"cooldowns":[]}"#,
        r#"{"version":2,"scan":{"exclude_directories":["../target"]}}"#,
        r#"{"version":2,"scan":{"exclude_directories":["C:/target"]}}"#,
        r#"{"version":2,"scan":{"exclude_directories":["*/target"]}}"#,
        r#"{"version":2,"extra":true}"#,
    ] {
        assert!(Policy::parse(json).is_err(), "accepted {json}");
    }
    let duplicate = r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#;
    assert!(Policy::from_arguments(&[duplicate.into(), duplicate.into()]).is_err());
}

#[test]
fn loads_a_policy_file_and_inline_json_together() {
    let file = std::env::temp_dir().join(format!(
        "fxsec-policy-{}-{}.json",
        std::process::id(),
        NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(
        &file,
        "\u{feff}{\"version\":2,\"scan\":{\"exclude_directories\":[\"vendor/cache\"]}}",
    )
    .expect("write policy");
    let policy = Policy::from_arguments(&[
        file.to_string_lossy().into_owned(),
        r#"{"version":2,"cooldowns":[{"resource":"delivery","check":"Cooldown.IsActive","arm":"Cooldown.Start"}]}"#.into(),
    ]);
    fs::remove_file(&file).expect("remove policy");
    let policy = policy.expect("load and merge policies");
    assert_eq!(policy.cooldowns().len(), 1);
    assert_eq!(policy.scan().excluded_directories().len(), 2);
}

#[test]
fn combines_framework_sections_and_rejects_conflicting_contracts() {
    let callbacks = r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}]}]}"#;
    let sinks = r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3}}]}]}"#;
    let combined = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_payload"}],"sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3}}]}]}"#).unwrap();
    let split = Policy::from_arguments(&[callbacks.into(), sinks.into()]).unwrap();
    assert_eq!(combined.callbacks(), split.callbacks());
    assert_eq!(
        combined.sink("MyCore.GiveItem"),
        split.sink("MyCore.GiveItem")
    );

    let conflicting = r#"{"version":2,"frameworks":[{"id":"mi_core","callbacks":[{"target":"MyCore.RegisterCallback","signature":"source_reply_payload"}]}]}"#;
    assert!(Policy::from_arguments(&[callbacks.into(), conflicting.into()]).is_err());
    let wrong_sale = r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.GiveItem","kind":"inventory_add","arguments":{"recipient":1,"item":2,"amount":3},"verifies_sale_removal":true}]}]}"#;
    assert!(Policy::parse(wrong_sale).is_err());
    let conflicting_role = r#"{"version":2,"frameworks":[{"id":"mi_core","player_lookups":["MyCore.RegisterCallback"]}]}"#;
    assert!(Policy::from_arguments(&[callbacks.into(), conflicting_role.into()]).is_err());
}

#[test]
fn validates_declared_sink_argument_roles() {
    let accepted = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1,"account":2,"amount":3}}],"player_methods":[{"method":"Functions.Give","kind":"inventory_add","arguments":{"item":1,"amount":2}}]}]}"#).unwrap();
    let sink = accepted.sink("MyCore.Pay").unwrap();
    assert_eq!(sink.arguments.recipient(), Some(0));
    assert_eq!(sink.arguments.account(), Some(1));
    assert_eq!(sink.arguments.amount(), Some(2));
    assert_eq!(sink.arguments.item(), None);

    for json in [
        // `arguments` is required.
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add"}]}]}"#,
        // Money needs an amount and cannot take an item.
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":1,"item":2}}]}]}"#,
        // Inventory needs an item and cannot take an account.
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Give","kind":"inventory_add","arguments":{"amount":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Give","kind":"inventory_add","arguments":{"item":1,"account":2}}]}]}"#,
        // Positions are one-based, bounded, and distinct.
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":0}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":17}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1,"amount":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"amount":1,"extra":2}}]}]}"#,
        // Player methods act on their receiver.
        r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"recipient":1,"amount":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions..Pay","kind":"money_add","arguments":{"amount":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"Functions.Give","kind":"inventory_add","arguments":{"item":1},"verifies_sale_removal":true}]}]}"#,
    ] {
        assert!(Policy::parse(json).is_err(), "accepted {json}");
    }

    let first = r#"{"version":2,"frameworks":[{"id":"a","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"account":1,"amount":2}}]}]}"#;
    let same = r#"{"version":2,"frameworks":[{"id":"b","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"account":1,"amount":2}}]}]}"#;
    let moved = r#"{"version":2,"frameworks":[{"id":"b","player_methods":[{"method":"Functions.Pay","kind":"money_add","arguments":{"amount":1}}]}]}"#;
    assert!(Policy::from_arguments(&[first.into(), same.into()]).is_ok());
    assert!(Policy::from_arguments(&[first.into(), moved.into()]).is_err());
}

#[test]
fn export_targets_accept_dashed_resource_names_only() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports.my-res.Give","kind":"inventory_add","arguments":{"recipient":1,"item":2}}]}]}"#).unwrap();
    assert!(policy.sink("exports.my-res.Give").is_some());
    assert!(
        Policy::default()
            .sink("exports.qb-inventory.RemoveItem")
            .is_some()
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"MyCore.my-res.Give","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports.my-res.Gi-ve","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sinks":[{"target":"exports..Give","kind":"inventory_add","arguments":{"item":1}}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_inventory_count_contracts() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}},{"method":"bag.get","arguments":{"item":1},"field":"amount"}]}]}"#).unwrap();
    assert!(policy.inventory_count("Bag.Count").is_some());
    let (receiver, spec) = policy.inventory_count_method("player.bag.get").unwrap();
    assert_eq!(receiver, "player");
    assert_eq!(spec.field.as_deref(), Some("amount"));
    assert!(
        Policy::default()
            .inventory_count("exports.ox_inventory.Search")
            .is_some()
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"method":"get","arguments":{"recipient":1,"item":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2},"selector":{"position":2,"value":"count"}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","method":"get","arguments":{"recipient":1,"item":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"exports.ox_inventory.GetItemCount","arguments":{"recipient":2,"item":1}}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_inventory_check_contracts() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":3}},{"method":"bag.has","arguments":{"item":1}}]}]}"#).unwrap();
    assert!(policy.inventory_check("Bag.Has").is_some());
    let (receiver, spec) = policy
        .inventory_check_method("player.bag.has", None)
        .unwrap();
    assert_eq!(receiver, "player");
    assert_eq!(spec.arguments.amount(), None);
    assert!(
        Policy::default()
            .inventory_check("exports.qb-inventory.HasItem")
            .is_some()
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"method":"has","arguments":{"recipient":1,"item":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2,"amount":17}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"target":"exports.qb-inventory.HasItem","arguments":{"recipient":2,"item":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}}],"inventory_checks":[{"target":"Bag.Count","arguments":{"recipient":1,"item":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","inventory_counts":[{"method":"get","arguments":{"item":1},"field":"count","item_lists":true}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn scopes_inventory_check_methods_to_player_lookups() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[
        {"id":"a","player_lookups":["A.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1,"amount":2}}]},
        {"id":"b","player_lookups":["B.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1,"amount":2},"item_lists":true,"lookups":["B.Get"]}]}
    ]}"#).unwrap();
    let scoped = |lookup| {
        policy
            .inventory_check_method("player.Functions.Has", lookup)
            .map(|(_, spec)| spec.item_lists)
    };
    assert_eq!(scoped(Some("B.Get")), Some(true));
    assert_eq!(scoped(Some("A.Get")), Some(false));
    assert_eq!(scoped(None), Some(false));

    let only_scoped = Policy::parse(r#"{"version":2,"frameworks":[{"id":"b","player_lookups":["B.Get"],"inventory_checks":[{"method":"Functions.Has","arguments":{"item":1},"lookups":["B.Get"]}]}]}"#).unwrap();
    assert!(
        only_scoped
            .inventory_check_method("player.Functions.Has", Some("A.Get"))
            .is_none()
    );
    assert!(
        Policy::default()
            .inventory_check_method(
                "player.Functions.HasItem",
                Some("exports.qbx_core.GetPlayer")
            )
            .is_some_and(|(_, spec)| spec.item_lists)
    );
    assert!(
        Policy::default()
            .inventory_check_method(
                "player.Functions.HasItem",
                Some("QBCore.Functions.GetPlayer")
            )
            .is_some_and(|(_, spec)| !spec.item_lists)
    );

    for invalid in [
        // A scope must name a declared player lookup.
        r#"{"version":2,"frameworks":[{"id":"x","inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get"]}]}]}"#,
        // Function targets cannot be scoped.
        r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get"],"inventory_checks":[{"target":"Bag.Has","arguments":{"recipient":1,"item":2},"lookups":["X.Get"]}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get"],"inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get","X.Get"]}]}]}"#,
        // Overlapping scopes with different contracts conflict.
        r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["X.Get","Y.Get"],"inventory_checks":[{"method":"has","arguments":{"item":1},"lookups":["X.Get"]},{"method":"has","arguments":{"item":1},"item_lists":true,"lookups":["X.Get","Y.Get"]}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_core_object_sources() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my:getObject","root":"MyCore"},{"factory":"exports.my.Get","root":"MyCore"}]}]}"#).unwrap();
    assert!(
        policy
            .core_objects()
            .iter()
            .any(|core| core.source.event() == Some("my:getObject"))
    );
    assert!(
        Policy::default()
            .core_objects()
            .iter()
            .any(|core| core.source.event() == Some("esx:getSharedObject"))
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"root":"MyCore"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my:get","factory":"exports.my.Get","root":"MyCore"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"","root":"MyCore"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"my get","root":"MyCore"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","core_objects":[{"event":"esx:getSharedObject","root":"Other"}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_player_job_and_group_fields() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["data.job.name","getJob().name"],"player_group_fields":["getGroup()","perm.level"]}]}"#).unwrap();
    assert!(
        policy
            .player_job_fields()
            .contains(&"getJob().name".to_owned())
    );
    assert!(
        policy
            .player_group_fields()
            .contains(&"getGroup()".to_owned())
    );
    assert!(
        Policy::default()
            .player_group_fields()
            .contains(&"getGroup()".to_owned())
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["getJob(1).name"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["getJob.().name"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["()"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["get:Group()"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_job_fields":["rank"],"player_group_fields":["rank"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","player_group_fields":["job.name"]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn accepts_money_set_contracts() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_methods":[{"method":"wallet.set","kind":"money_set","arguments":{"account":1,"amount":2}}]}]}"#).unwrap();
    let (_, method) = policy.player_method("player.wallet.set").unwrap();
    assert_eq!(method.kind, super::SinkKind::MoneySet);
    assert!(Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","player_methods":[{"method":"wallet.set","kind":"money_set","arguments":{"item":1}}]}]}"#).is_err());
}

#[test]
fn validates_permission_check_contracts() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":2,"permission":1}}]}]}"#).unwrap();
    let check = policy.permission_check("MyCore.HasPermission").unwrap();
    assert_eq!(
        (check.arguments.identity(), check.arguments.permission()),
        (1, 0)
    );
    assert!(
        Policy::default()
            .permission_check("QBCore.Functions.HasPermission")
            .is_some()
    );
    for json in [
        r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":1,"permission":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"MyCore.HasPermission","arguments":{"identity":0,"permission":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","permission_checks":[{"target":"HasPermission","arguments":{"identity":1,"permission":2}}]}]}"#,
        // A permission check cannot also be a player lookup.
        r#"{"version":2,"frameworks":[{"id":"x","player_lookups":["MyCore.Check"],"permission_checks":[{"target":"MyCore.Check","arguments":{"identity":1,"permission":2}}]}]}"#,
    ] {
        assert!(Policy::parse(json).is_err(), "accepted {json}");
    }
}

#[test]
fn resolves_player_methods_by_their_longest_suffix() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","player_methods":[{"method":"pay","kind":"money_add","arguments":{"amount":1}},{"method":"wallet.pay","kind":"money_remove","arguments":{"amount":1}}]}]}"#).unwrap();
    let (receiver, method) = policy.player_method("player.wallet.pay").unwrap();
    assert_eq!((receiver, method.method.as_str()), ("player", "wallet.pay"));
    let (receiver, method) = policy.player_method("player.pay").unwrap();
    assert_eq!((receiver, method.method.as_str()), ("player", "pay"));
    assert!(policy.player_method("pay").is_none());
    assert!(policy.player_method("player.repay").is_none());
    assert!(
        Policy::default()
            .player_method("Player.Functions.AddMoney")
            .is_some()
    );
}

#[test]
fn bundled_profile_can_be_loaded_explicitly_without_changing_contracts() {
    let default = Policy::default();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/policies/qbox.json");
    let repeated = Policy::from_arguments(&[path.to_owned()]).expect("bundled profile file");
    assert_eq!(
        default.sink("exports.qbx_core.AddMoney"),
        repeated.sink("exports.qbx_core.AddMoney")
    );
    assert!(repeated.is_player_lookup("exports.qbx_core.GetPlayer"));
}

#[test]
fn validation_and_conflict_errors_name_the_contract() {
    let error = |json: &str| format!("{:#}", Policy::parse(json).unwrap_err());
    assert_eq!(
        error(
            r#"{"version":2,"frameworks":[{"id":"a","sinks":[{"target":"A.Pay","kind":"money_add","arguments":{"recipient":1,"amount":2}}]},{"id":"b","sinks":[{"target":"A.Pay","kind":"money_add","arguments":{"recipient":1,"amount":3}}]}]}"#
        ),
        "conflicting sink contract `A.Pay`"
    );
    assert_eq!(
        error(
            r#"{"version":2,"frameworks":[{"id":"a","player_methods":[{"method":"Pay","kind":"money_add","arguments":{"recipient":1,"amount":2}}]}]}"#
        ),
        "invalid player method contract `Pay`: player methods act on their receiver and cannot declare a recipient"
    );
    assert_eq!(
        error(
            r#"{"version":2,"cooldowns":[{"resource":"r","check":"C.Is","arm":"C.Arm"},{"resource":"r","check":"C.Is","arm":"C.Other"}]}"#
        ),
        "duplicate cooldown target for resource `r`"
    );
}

#[test]
fn validates_client_reply_contracts() {
    let policy = Policy::parse(
        r#"{"version":2,"frameworks":[{"id":"x","client_replies":[{"target":"X.Ask","callback":3},{"target":"X.Await"}]}]}"#,
    )
    .unwrap();
    assert_eq!(
        policy
            .client_reply("X.Ask")
            .and_then(|spec| spec.callback)
            .map(|position| position.index()),
        Some(2)
    );
    assert!(policy.client_reply("X.Await").unwrap().callback.is_none());
    assert!(policy.client_reply("X.Other").is_none());
    assert!(policy.describes_table("X"));

    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","client_replies":[{"target":"X.Ask","callback":0}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","client_replies":[{"target":"X.Ask","callback":17}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","client_replies":[{"target":"not a target"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","client_replies":[{"target":"X.Ask"}],"player_lookups":["X.Ask"]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_sql_parameters_and_sensitive_columns() {
    let policy = Policy::parse(
        r#"{"version":2,"frameworks":[{"id":"x","sql_queries":[{"target":"Db.exec","arguments":{"query":1,"parameters":2}}],"sensitive_columns":[{"table":"Characters","columns":["Cash","job"]}]}]}"#,
    )
    .unwrap();
    assert_eq!(
        policy.sql_query("Db.exec").unwrap().arguments.parameters(),
        Some(1)
    );
    assert!(policy.is_sensitive_column("characters", "cash"));
    assert!(!policy.is_sensitive_column("characters", "skin"));
    assert!(!policy.is_sensitive_column("vehicles", "cash"));

    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","sql_queries":[{"target":"Db.exec","arguments":{"query":1,"parameters":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sensitive_columns":[{"table":"bad-name","columns":["cash"]}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sensitive_columns":[{"table":"characters","columns":[]}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sensitive_columns":[{"table":"characters","columns":["cash","CASH"]}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_clamp_contracts() {
    let policy = Policy::parse(
        r#"{"version":2,"frameworks":[{"id":"x","clamps":[{"target":"Utils.clamp","arguments":{"value":3,"lower":1,"upper":2}}]}]}"#,
    )
    .unwrap();
    let clamp = policy.clamp("Utils.clamp").unwrap();
    assert_eq!(
        (
            clamp.arguments.value(),
            clamp.arguments.lower(),
            clamp.arguments.upper()
        ),
        (2, 0, 1)
    );
    assert!(policy.clamp("Utils.other").is_none());

    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","clamps":[{"target":"Utils.clamp","arguments":{"value":1,"lower":1,"upper":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","clamps":[{"target":"Utils.clamp","arguments":{"value":1,"lower":2}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","clamps":[{"target":"bad target","arguments":{"value":1,"lower":2,"upper":3}}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_sql_transaction_contracts() {
    let policy = Policy::parse(
        r#"{"version":2,"frameworks":[{"id":"x","sql_transactions":[{"target":"Db.tx","arguments":{"queries":1,"parameters":2}}]}]}"#,
    )
    .unwrap();
    let transaction = policy.sql_transaction("Db.tx").unwrap();
    assert_eq!(
        (
            transaction.arguments.queries(),
            transaction.arguments.parameters()
        ),
        (0, Some(1))
    );
    for invalid in [
        r#"{"version":2,"frameworks":[{"id":"x","sql_transactions":[{"target":"Db.tx","arguments":{"queries":1,"parameters":1}}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"x","sql_transactions":[{"target":"Db.tx","arguments":{}}]}]}"#,
    ] {
        assert!(Policy::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn validates_deferred_callbacks_yielding_calls_and_state_keys() {
    let accepted = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"MyCore.Later","callback":2}],"yielding_calls":["MyCore.WaitReady","exports.my-core.waitReady"],"sensitive_state_keys":["isAdmin","job:grade"]}]}"#).unwrap();
    assert_eq!(
        accepted
            .deferred_callback("MyCore.Later")
            .map(|spec| spec.callback.index()),
        Some(1)
    );
    assert!(accepted.is_yielding_call("MyCore.WaitReady"));
    assert!(accepted.is_sensitive_state_key("job:grade"));
    assert!(!accepted.is_sensitive_state_key("isadmin"));
    for json in [
        r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"MyCore.Later","callback":0}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"My Core.Later","callback":1}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"MyCore.Later"}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","yielding_calls":["MyCore..Wait"]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_state_keys":[""]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_state_keys":["is admin"]}]}"#,
        // A deferred callback is a role of its own.
        r#"{"version":2,"frameworks":[{"id":"mi_core","deferred_callbacks":[{"target":"MyCore.Pay","callback":2}],"sinks":[{"target":"MyCore.Pay","kind":"money_add","arguments":{"recipient":1,"amount":2}}]}]}"#,
    ] {
        assert!(Policy::parse(json).is_err(), "accepted {json}");
    }
}

#[test]
fn validates_owner_columns_of_sensitive_tables() {
    let policy = Policy::parse(r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_columns":[{"table":"characters","columns":["cash"],"owner_columns":["owner_id"]}]}]}"#).unwrap();
    assert!(policy.is_owner_column("Characters", "OWNER_ID"));
    assert!(!policy.is_owner_column("characters", "cash"));
    for json in [
        r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_columns":[{"table":"characters","columns":["cash"],"owner_columns":["owner id"]}]}]}"#,
        r#"{"version":2,"frameworks":[{"id":"mi_core","sensitive_columns":[{"table":"characters","columns":["cash"],"owner_columns":["owner","OWNER"]}]}]}"#,
    ] {
        assert!(Policy::parse(json).is_err(), "accepted {json}");
    }
}
