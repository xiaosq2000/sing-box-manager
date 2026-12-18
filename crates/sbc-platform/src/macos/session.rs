use crate::{DesktopSession, command::CommandRunner};

pub fn probe(runner: &dyn CommandRunner, uid: u32) -> DesktopSession {
    match runner.run("launchctl", &["print", &format!("gui/{uid}")], None) {
        Ok(_) => DesktopSession::Interactive,
        Err(err) if err.contains("Could not find domain") || err.contains("No such process") => {
            DesktopSession::Headless
        }
        Err(err) => DesktopSession::Unknown(err),
    }
}

#[test]
fn probes_user_gui_domain_not_service() {
    struct Launchctl(Result<String, String>);
    impl CommandRunner for Launchctl {
        fn run(&self, program: &str, args: &[&str], _: Option<&[u8]>) -> Result<String, String> {
            assert_eq!(program, "launchctl");
            assert_eq!(args, ["print", "gui/501"]);
            self.0.clone()
        }
    }
    assert_eq!(
        probe(&Launchctl(Ok(String::new())), 501),
        DesktopSession::Interactive
    );
    assert_eq!(
        probe(&Launchctl(Err("Could not find domain".into())), 501),
        DesktopSession::Headless
    );
    assert_eq!(
        probe(&Launchctl(Err("permission denied".into())), 501),
        DesktopSession::Unknown("permission denied".into())
    );
}
