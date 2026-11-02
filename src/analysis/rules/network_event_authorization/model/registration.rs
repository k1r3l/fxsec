#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum HandlerSignature {
    Network,
    OxLibCallback,
    QbCoreCallback,
}

#[derive(Clone, Copy)]
pub(super) enum RegistrationSpec {
    Network {
        target: &'static str,
    },
    Callback {
        target: &'static str,
        signature: HandlerSignature,
    },
}

pub(super) const REGISTRATION_SPECS: [RegistrationSpec; 4] = [
    RegistrationSpec::Network {
        target: "RegisterNetEvent",
    },
    RegistrationSpec::Network {
        target: "RegisterServerEvent",
    },
    RegistrationSpec::Callback {
        target: "lib.callback.register",
        signature: HandlerSignature::OxLibCallback,
    },
    RegistrationSpec::Callback {
        target: "QBCore.Functions.CreateCallback",
        signature: HandlerSignature::QbCoreCallback,
    },
];

pub(super) const NATIVE_ROOTS: [&str; 9] = [
    "RegisterNetEvent",
    "RegisterServerEvent",
    "AddEventHandler",
    "lib",
    "QBCore",
    "Citizen",
    "CreateThread",
    "_G",
    "_ENV",
];
pub(super) const NATIVE_FIELD_PATHS: [&str; 8] = [
    "lib",
    "lib.callback",
    "lib.callback.register",
    "QBCore",
    "QBCore.Functions",
    "QBCore.Functions.CreateCallback",
    "Citizen.CreateThread",
    "CreateThread",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RegistrationAlias {
    Network,
    Callback(HandlerSignature),
    Handler,
}

pub(super) fn registration_alias_for_target(target: &str) -> Option<RegistrationAlias> {
    if target == "AddEventHandler" {
        return Some(RegistrationAlias::Handler);
    }
    REGISTRATION_SPECS.iter().find_map(|spec| match spec {
        RegistrationSpec::Network {
            target: known_target,
        } if *known_target == target => Some(RegistrationAlias::Network),
        RegistrationSpec::Callback {
            target: known_target,
            signature,
        } if *known_target == target => Some(RegistrationAlias::Callback(*signature)),
        RegistrationSpec::Network { .. } | RegistrationSpec::Callback { .. } => None,
    })
}
