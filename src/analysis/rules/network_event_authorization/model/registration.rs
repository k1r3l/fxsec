use crate::policy::{CallbackSignature, CallbackSpec};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum HandlerSignature {
    Network,
    SourcePayloadCallback,
    SourceReplyPayloadCallback,
    /// `RegisterCommand(name, function(source, args, rawCommand), restricted)`:
    /// any player may run it unless `restricted`, when only players allowed
    /// the ACE `command.<name>` may.
    Command {
        restricted: bool,
    },
}

pub(super) const NETWORK_REGISTRATION_TARGETS: [&str; 2] =
    ["RegisterNetEvent", "RegisterServerEvent"];

pub(super) const NATIVE_ROOTS: [&str; 7] = [
    "RegisterNetEvent",
    "RegisterServerEvent",
    "AddEventHandler",
    "Citizen",
    "CreateThread",
    "_G",
    "_ENV",
];
pub(super) const NATIVE_FIELD_PATHS: [&str; 2] = ["Citizen.CreateThread", "CreateThread"];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RegistrationAlias {
    Network,
    Callback(HandlerSignature),
    Handler,
}

pub(super) fn registration_alias_for_target(
    target: &str,
    callbacks: &[CallbackSpec],
) -> Option<RegistrationAlias> {
    if target == "AddEventHandler" {
        return Some(RegistrationAlias::Handler);
    }
    if NETWORK_REGISTRATION_TARGETS.contains(&target) {
        return Some(RegistrationAlias::Network);
    }
    callbacks
        .iter()
        .find(|spec| spec.target == target)
        .map(|spec| {
            RegistrationAlias::Callback(match spec.signature {
                CallbackSignature::SourcePayload => HandlerSignature::SourcePayloadCallback,
                CallbackSignature::SourceReplyPayload => {
                    HandlerSignature::SourceReplyPayloadCallback
                }
            })
        })
}
