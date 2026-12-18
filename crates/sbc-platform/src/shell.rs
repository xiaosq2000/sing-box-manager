use sbc_core::shell::{remove_env_file, write_env_file};
use sbc_core::state_machine::ShellEnvAdapter;
use sbm_config::LocalProxyAuth;

/// Unix shell environment adapter managing `<config>/env.sh`.
#[derive(Debug, Clone)]
pub struct PosixShellEnv {
    pub layout: sbc_core::paths::Layout,
}

impl ShellEnvAdapter for PosixShellEnv {
    fn enable(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        write_env_file(&self.layout, port, auth)
    }

    fn disable(&self, _port: u16, _auth: Option<&LocalProxyAuth>) -> Result<(), String> {
        remove_env_file(&self.layout)
    }
}

#[test]
fn manages_env_file() {
    let root = std::env::temp_dir().join(format!("sbc-posix-shell-{}", std::process::id()));
    let shell = PosixShellEnv {
        layout: sbc_core::paths::Layout::in_dir(&root),
    };
    shell.enable(1080, None).unwrap();
    let file = shell.layout.env_file();
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("127.0.0.1:1080")
    );
    shell.disable(1080, None).unwrap();
    assert!(!file.exists());
    std::fs::remove_dir_all(root).unwrap();
}
