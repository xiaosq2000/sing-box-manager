//! Archive member contract.
use sbc_core::paths::Layout;
use sbm_model::ClientOs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMember(pub &'static str);

impl HostMember {
    pub fn installed_path(self, layout: &Layout) -> PathBuf {
        layout.cli_dir().join(self.0)
    }
}

pub struct HostLayout {
    pub cli: HostMember,
    pub service_entry: HostMember,
}

impl HostLayout {
    pub const fn for_os(os: ClientOs) -> Self {
        Self {
            cli: HostMember(os.host_cli()),
            service_entry: HostMember(os.host_service_entry()),
        }
    }

    pub fn members(&self) -> impl Iterator<Item = HostMember> {
        std::iter::once(self.cli)
            .chain((self.cli != self.service_entry).then_some(self.service_entry))
    }
}

#[test]
fn installed_members_and_service_entry_for_each_os() {
    let layout = Layout::in_dir(std::path::Path::new("fixture"));
    for os in [ClientOs::Linux, ClientOs::Darwin, ClientOs::Windows] {
        let names: Vec<_> = os.host_members().iter().copied().rev().collect();
        let host = HostLayout::for_os(os);
        assert_eq!(host.cli.0, names[0]);
        assert_eq!(host.service_entry.0, *names.last().unwrap());
        assert_eq!(
            host.members()
                .map(|m| m.installed_path(&layout))
                .collect::<Vec<_>>(),
            names
                .iter()
                .map(|n| layout.cli_dir().join(n))
                .collect::<Vec<_>>()
        );
    }
}
