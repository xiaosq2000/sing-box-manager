//! A host can be claimed once. Even concurrent initializers cannot replace the claim.
use crate::{
    deploy::DeploymentRole,
    ssh::{SshSession, shell_quote},
};
use serde::{Deserialize, Serialize};

pub const FILE: &str = "/var/lib/sbm-reconcile/identity.json";
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostIdentity {
    format_version: u32,
    role: DeploymentRole,
    node_id: String,
}

impl HostIdentity {
    pub fn new(role: DeploymentRole, id: &str) -> Self {
        Self {
            format_version: 1,
            role,
            node_id: id.into(),
        }
    }
    pub fn check(&self, raw: &str) -> Result<(), String> {
        let found: Self = serde_json::from_str(raw).map_err(|_| "invalid host identity.json")?;
        if found != *self {
            return Err(format!(
                "refusing wrong role or node: expected {:?} {}, found {:?} {}",
                self.role, self.node_id, found.role, found.node_id
            ));
        }
        Ok(())
    }
    pub fn verify(&self, ssh: &SshSession) -> Result<bool, String> {
        let script = format!(
            "if test -e {FILE} || test -L {FILE}; then test ! -L {FILE}; test -f {FILE}; test -s {FILE}; test \"$(stat -c %U:%G:%a {FILE})\" = root:sbm:640; cat {FILE}; elif test -e /etc/systemd/system/sbm.service || test -e /var/lib/sing-box-manager/sbm.db; then echo LEGACY_PORTAL; fi"
        );
        let out = ssh.run_remote(&format!("sudo -n sh -eu -c {}", shell_quote(&script)), None)?;
        match out.stdout.trim() {
            "" => Ok(false),
            "LEGACY_PORTAL" if self.role == DeploymentRole::Portal => Ok(false),
            "LEGACY_PORTAL" => Err("refusing edge operation on legacy Portal".into()),
            raw => {
                self.check(raw)?;
                Ok(true)
            }
        }
    }
    pub fn claim(&self, ssh: &SshSession) -> Result<(), String> {
        let script = format!(
            "install -d -m 0750 -o root -g sbm /var/lib/sbm-reconcile; tmp=$(mktemp {FILE}.XXXXXX); trap 'rm -f \"$tmp\"' EXIT; cat >\"$tmp\"; chown root:sbm \"$tmp\"; chmod 0640 \"$tmp\"; ln -T \"$tmp\" {FILE} || (test ! -L {FILE} && test -f {FILE}); cat {FILE}"
        );
        let out = ssh.run_remote(
            &format!("sudo -n sh -eu -c {}", shell_quote(&script)),
            Some(&serde_json::to_vec(self).map_err(|e| e.to_string())?),
        )?;
        self.check(out.stdout.trim())
    }
}
