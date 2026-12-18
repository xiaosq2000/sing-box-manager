use crate::DesktopSession;

pub fn probe(mut getenv: impl FnMut(&str) -> Option<String>) -> DesktopSession {
    let mut present = |name| getenv(name).is_some_and(|value| !value.trim().is_empty());
    if (present("DISPLAY") || present("WAYLAND_DISPLAY")) && present("DBUS_SESSION_BUS_ADDRESS") {
        DesktopSession::Interactive
    } else {
        DesktopSession::Headless
    }
}

#[test]
fn requires_both_display_and_session_bus() {
    let bus = "DBUS_SESSION_BUS_ADDRESS";
    for (vars, expected) in [
        (vec![], DesktopSession::Headless),
        (vec![bus], DesktopSession::Headless),
        (vec!["DISPLAY"], DesktopSession::Headless),
        (vec!["WAYLAND_DISPLAY"], DesktopSession::Headless),
        (vec!["DISPLAY", bus], DesktopSession::Interactive),
        (vec!["WAYLAND_DISPLAY", bus], DesktopSession::Interactive),
    ] {
        assert_eq!(
            probe(|name| vars.contains(&name).then(|| "set".into())),
            expected
        );
    }
    assert_eq!(probe(|_| Some(" ".into())), DesktopSession::Headless);
}
