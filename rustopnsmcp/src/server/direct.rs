//! The direct-commit tools: a firmware action, a config.xml revert and an IDS
//! rule update, each a plan unless `confirm` is `true`.
//!
//! `confirm: true` needs `--allow-direct-commit`. That check runs in
//! `call_tool`, where the audit scope lives, before any request to the device;
//! `--allow-direct-commit` alone governs these tools, and the change-set write
//! policy does not apply. A confirmed call runs under the device guard and
//! lease (see `confirm.rs`), so it cannot overlap a change set on the device.

use super::{OpnsenseServer, WRITE_TOOLS, respond};
use mecmcp_server::{authorize_call, tool_error};
use rmcp::{
    RoleServer,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, JsonObject},
    service::RequestContext,
    tool, tool_router,
};
use rustopnsmcp_core::{
    client::OpnsenseClient,
    error::OpnsenseError,
    tools::{backup, firmware, ids},
};
use std::future::Future;

/// The tools `--allow-direct-commit` gates.
pub(super) const DIRECT_COMMIT_TOOLS: [&str; 3] = [
    "upgrade_opnsense_firmware",
    "revert_opnsense_config_backup",
    "update_opnsense_ids_rules",
];

/// Whether this call would change the device: a direct-commit tool with
/// `confirm: true`. Any other `confirm` value fails argument parsing later.
pub(super) fn is_confirmed(tool: &str, arguments: Option<&JsonObject>) -> bool {
    DIRECT_COMMIT_TOOLS.contains(&tool)
        && arguments.and_then(|arguments| arguments.get("confirm"))
            == Some(&serde_json::Value::Bool(true))
}

impl OpnsenseServer {
    /// The change set on `device` that is applying or inside a confirm
    /// window, if any.
    async fn change_set_in_flight(&self, device: &str) -> Option<String> {
        self.coordinator
            .change_sets()
            .await
            .into_iter()
            .find(|record| {
                record.device == device
                    && record.state == mecmcp_changeset::ChangeSetState::Applying
            })
            .map(|record| record.id)
    }

    /// The shared body of the three tools: scope, client, then the plan, or
    /// the act under the device guard and lease.
    ///
    /// `excludes_change_sets` refuses the act while a change set on the device
    /// is applying or in a confirm window, or while a firmware job this server
    /// started is still going. The IDS update and a firmware `check` do not
    /// touch the configuration, so they skip both.
    /// `starts_firmware_job` records the start of a firmware update, upgrade
    /// or reboot, so later applies and reverts wait for it.
    #[allow(clippy::too_many_arguments)]
    async fn direct_device<PlanFn, PlanFut, ActFn, ActFut>(
        &self,
        context: &RequestContext<RoleServer>,
        tool: &'static str,
        device: &str,
        confirmed: bool,
        excludes_change_sets: bool,
        starts_firmware_job: bool,
        plan: PlanFn,
        act: ActFn,
    ) -> CallToolResult
    where
        PlanFn: FnOnce(OpnsenseClient) -> PlanFut,
        PlanFut: Future<Output = Result<serde_json::Value, OpnsenseError>>,
        ActFn: FnOnce(OpnsenseClient) -> ActFut,
        ActFut: Future<Output = Result<serde_json::Value, OpnsenseError>>,
    {
        let caller = Self::caller(context);
        if let Err(error) = authorize_call(caller.as_ref(), tool, Some(device), WRITE_TOOLS) {
            return tool_error(error);
        }
        let client = match self.client_for(device) {
            Ok(client) => client,
            Err(result) => return *result,
        };
        if !confirmed {
            return respond::respond_device(tool, plan(client).await);
        }
        let _guard = match self.device_guard(device).await {
            Ok(guard) => guard,
            Err(refusal) => return tool_error(refusal),
        };
        if excludes_change_sets && let Some(id) = self.change_set_in_flight(device).await {
            return tool_error(format!(
                "{tool} refused: change set {id} on '{device}' is applying or has a confirm \
                 window open; confirm or cancel it first"
            ));
        }
        if excludes_change_sets && let Err(refusal) = self.require_firmware_settled(device).await {
            return tool_error(format!("{tool} {refusal}"));
        }
        let _lease = match self.take_lease(device, tool).await {
            Ok(lease) => lease,
            Err(refusal) => return tool_error(refusal),
        };
        if starts_firmware_job {
            self.firmware_jobs().insert(device.to_owned(), None);
        }
        let result = act(client).await;
        // A definite error means no job started; an unknown outcome may have.
        if starts_firmware_job
            && result
                .as_ref()
                .is_err_and(|error| !error.is_indeterminate())
        {
            self.firmware_jobs().remove(device);
        }
        respond::respond_device(tool, result)
    }
}

#[tool_router(router = direct_tool_router, vis = "pub(crate)")]
impl OpnsenseServer {
    #[tool(
        name = "upgrade_opnsense_firmware",
        description = "Firmware actions on an OPNsense device: action is check, update, \
                       upgrade or reboot. Without confirm (or with confirm false) this \
                       returns a plan and changes nothing: installed and offered versions, \
                       whether a reboot is needed, package counts, the firmware job state \
                       and the tail of the last job log. update and upgrade need \
                       expected_target, the version the plan offered. confirm: true runs the \
                       action and needs the server to run with --allow-direct-commit; there \
                       is no approval step and no automatic rollback. It is refused while a \
                       change set on the device is applying or has an open confirm window \
                       (check excepted), and for a while after a firmware job this server \
                       started. The tool starts a firmware job and returns without \
                       awaiting it: plan again to read its progress. The job looks the \
                       repository up again when it starts, so it can install a newer \
                       version than the plan showed: run check just before. An update or upgrade \
                       may reboot the device, and reboot does so at once, leaving it \
                       unreachable for a while. \
                       A token with a write limit cannot confirm. \
                       Output is redacted: values matching known secret patterns (API keys \
                       and secrets, pre-shared keys, private keys, certificates, password \
                       hashes) are replaced before being returned, and device-sourced \
                       content is marked as untrusted."
    )]
    async fn upgrade_opnsense_firmware(
        &self,
        Parameters(args): Parameters<firmware::FirmwareArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let args = &args;
        self.direct_device(
            &context,
            "upgrade_opnsense_firmware",
            &args.device,
            args.confirm == Some(true),
            args.action != firmware::FirmwareAction::Check,
            args.action != firmware::FirmwareAction::Check,
            |client| async move { firmware::plan_firmware_action(&client, args).await },
            |client| async move { firmware::run_firmware_action(&client, args).await },
        )
        .await
    }

    #[tool(
        name = "revert_opnsense_config_backup",
        description = "Restores an OPNsense config.xml backup, by the id \
                       list_opnsense_config_backups returns. Without confirm (or with \
                       confirm false) this returns a plan and changes nothing: the diff from \
                       the newest backup to the requested one, and newest_backup. confirm: \
                       true restores the backup, needs expected_newest_backup from the plan \
                       (any save since refuses it) and needs the server to run with \
                       --allow-direct-commit; there is no approval step and no automatic \
                       rollback. It is refused for a backup that would change this server's \
                       own access (key, user id, disabled, expiry, privileges), for one \
                       that changes the web interface settings (web_access_changed) unless \
                       allow_web_access_change is true, for the \
                       newest backup, while a change set on the device is applying or \
                       has an open confirm window, and for a while after a firmware job this \
                       server started. The result says whether the live \
                       configuration was read back equal to the backup (verified). A revert restores \
                       config.xml but not running services: they keep their settings until \
                       each is reconfigured or the device reboots. \
                       A token with a write limit cannot confirm. \
                       Output is redacted: values matching known secret patterns (API keys \
                       and secrets, pre-shared keys, private keys, certificates, password \
                       hashes) are replaced before being returned, and device-sourced \
                       content is marked as untrusted."
    )]
    async fn revert_opnsense_config_backup(
        &self,
        Parameters(args): Parameters<backup::RevertBackupArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let args = &args;
        self.direct_device(
            &context,
            "revert_opnsense_config_backup",
            &args.device,
            args.confirm == Some(true),
            true,
            false,
            |client| async move { backup::plan_config_revert(&client, args).await },
            |client| async move { backup::revert_config_backup(&client, args).await },
        )
        .await
    }

    #[tool(
        name = "update_opnsense_ids_rules",
        description = "Starts a download of the Suricata IDS rules on an OPNsense device. \
                       Without confirm (or with confirm false) this returns a plan and \
                       changes nothing: whether IDS is enabled, and each ruleset with enabled \
                       and modified_local. confirm: true starts the update and needs the \
                       server to run with --allow-direct-commit; there is no approval step \
                       and no automatic rollback. It is refused when no ruleset is enabled. \
                       The tool starts the job and returns without awaiting it, and the \
                       device reports no result: plan again later and compare \
                       modified_local. \
                       A token with a write limit cannot confirm. \
                       Output is redacted: values matching known secret patterns (API keys \
                       and secrets, pre-shared keys, private keys, certificates, password \
                       hashes) are replaced before being returned, and device-sourced \
                       content is marked as untrusted."
    )]
    async fn update_opnsense_ids_rules(
        &self,
        Parameters(args): Parameters<ids::IdsRulesArgs>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let args = &args;
        self.direct_device(
            &context,
            "update_opnsense_ids_rules",
            &args.device,
            args.confirm == Some(true),
            false,
            false,
            |client| async move { ids::plan_ids_rules_update(&client, args).await },
            |client| async move { ids::update_ids_rules(&client, args).await },
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests;
