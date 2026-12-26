use super::*;
use ratatui::style::Color;

fn ui() -> Ui {
    Ui {
        zh: false,
        color: false,
        glyphs: Glyphs::UNICODE,
    }
}

fn screen(app: &App) -> String {
    snapshot(app, &ui(), 80, 24).unwrap()
}

fn press(app: &mut App, key: char) {
    app.input(Key::Char(key));
}

#[test]
fn scenes_render_at_both_breakpoints_in_both_languages() {
    for &scene in Scene::value_variants() {
        let app = App::new(scene);
        for zh in [false, true] {
            for glyphs in [Glyphs::UNICODE, Glyphs::NERD_FONT] {
                let ui = Ui { zh, glyphs, ..ui() };
                for (w, h) in [
                    (1, 1),
                    (31, 9),
                    (32, 10),
                    (60, 20),
                    (75, 24),
                    (76, 24),
                    (80, 24),
                    (120, 34),
                ] {
                    let frame = snapshot(&app, &ui, w, h).unwrap();
                    assert_eq!(frame.lines().count(), h as usize);
                    assert!(
                        frame
                            .lines()
                            .all(|line| sbm_ui::display_width(line) <= w as usize)
                    );
                    if w >= 60 {
                        assert!(frame.contains("DEMO"), "{scene:?}: {frame}");
                        assert!(!frame.contains('\u{fffd}'));
                        assert_eq!(frame.contains('│'), w >= 76 && app.modal.is_none());
                    }
                }
            }
        }
    }
}

#[test]
fn terminal_palette_and_cursor_respect_color_policy() {
    for color in [true, false] {
        for &scene in Scene::value_variants() {
            let app = App::new(scene);
            let ui = Ui { color, ..ui() };
            let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
            term.draw(|f| app.draw(f, &ui)).unwrap();
            let cells = &term.backend().buffer().content;
            assert!(cells.iter().all(|c| c.bg == Color::Reset), "{scene:?}");
            if color {
                assert!(
                    cells.iter().all(|c| matches!(
                        c.fg,
                        Color::Reset
                            | Color::Cyan
                            | Color::Green
                            | Color::Yellow
                            | Color::Red
                            | Color::Blue
                    )),
                    "{scene:?}"
                );
                if !matches!(scene, Scene::Progress) {
                    assert!(
                        cells
                            .iter()
                            .any(|c| c.symbol() == "▸" && c.fg == Color::Cyan),
                        "{scene:?}"
                    );
                } else {
                    let green: String = cells
                        .iter()
                        .filter(|c| c.fg == Color::Green)
                        .map(|c| c.symbol())
                        .collect();
                    assert_eq!(green, "4.0");
                }
            } else {
                assert!(cells.iter().all(|c| c.fg == Color::Reset), "{scene:?}");
            }
        }
    }
}

#[test]
fn power_is_first_and_hints_follow_content_instead_of_window_height() {
    for scene in [Scene::Sbc, Scene::Single, Scene::Diagnosis] {
        for (width, height) in [(60, 20), (80, 24), (120, 40)] {
            let mut app = App::new(scene);
            for switch in ["● 已开启  [o 关闭]", "○ 已关闭  [o 开启]"] {
                let frame = snapshot(&app, &Ui { zh: true, ..ui() }, width, height).unwrap();
                let rows: Vec<_> = frame.lines().collect();
                assert!(rows[1].trim_start().starts_with(switch), "{frame}");
                let hints = rows.iter().position(|row| row.contains("q 退出")).unwrap();
                assert!(!rows[hints].contains("o "));
                assert!(
                    rows[hints - 1].is_empty() && !rows[hints - 2].is_empty(),
                    "{frame}"
                );
                assert!(rows[hints + 1..].iter().all(|line| line.is_empty()));
                press(&mut app, 'o');
            }
        }
    }
}

#[test]
fn one_authorized_exit_has_protocols_as_the_root() {
    let mut app = App::new(Scene::Single);
    let before = screen(&app);
    assert_eq!(before.matches("Singapore").count(), 1);
    assert!(before.contains("Protocols") && before.contains("▸  hysteria2"));
    assert!(!before.contains("Expand") && !before.contains("Nodes"));
    app.input(Key::Up);
    app.input(Key::Esc);
    assert_eq!(screen(&app), before);

    press(&mut app, 'p');
    assert!(screen(&app).contains("0/2"));
    app.now += 10;
    let measured = screen(&app);
    assert!(measured.contains("34 ms") && measured.contains("43 ms"));
    assert!(!app.busy());

    app.input(Key::Down);
    app.input(Key::Down);
    let preview = screen(&app);
    assert!(preview.contains("▸  trojan") && preview.contains("Singapore / hysteria2"));
    press(&mut app, 'd');
    assert!(app.busy());
    app.now += 15;
    assert!(screen(&app).contains("GitHub"));
    press(&mut app, 'm');
    assert!(screen(&app).contains("Check live path · Singapore / hysteria2"));
    app.input(Key::Esc);
    app.input(Key::Enter);
    assert!(screen(&app).contains("Singapore / trojan"));
    app.input(Key::Esc);
    assert!(screen(&app).contains("▸  trojan"));
}

#[test]
fn horizontal_keys_navigate_without_confirming_or_probing() {
    for (left, right) in [(Key::Left, Key::Right), (Key::Char('h'), Key::Char('l'))] {
        let mut app = App::new(Scene::Sbc);
        let start = screen(&app);
        app.input(left);
        assert_eq!(screen(&app), start);
        app.input(right);
        assert!(screen(&app).contains("Tokyo / hysteria2"));
        app.input(Key::Down);
        let protocol = screen(&app);
        assert!(protocol.contains("Tokyo / trojan") && protocol.contains("Singapore / hysteria2"));
        app.input(right);
        assert_eq!(screen(&app), protocol);
        app.input(left);
        assert_eq!(screen(&app), start);
        assert!(!app.busy());

        let mut single = App::new(Scene::Single);
        single.input(Key::Down);
        let before = screen(&single);
        single.input(left);
        single.input(right);
        assert_eq!(screen(&single), before);
    }
}

#[test]
fn space_and_enter_confirm_the_same_client_actions() {
    for confirm in [Key::Char(' '), Key::Enter] {
        let mut app = App::new(Scene::Sbc);
        app.input(confirm);
        app.input(Key::Down);
        app.input(confirm);
        assert!(screen(&app).contains("● On  [o Turn off]   Tokyo / trojan"));
        press(&mut app, 'r');
        app.input(Key::Down);
        app.input(confirm);
        assert!(screen(&app).contains("Proxy · Global"));
        press(&mut app, '?');
        let help = screen(&app);
        assert!(help.contains("→ / l") && help.contains("← / h") && help.contains("↵ / Space"));
        app.input(confirm);
        assert!(app.modal.is_none());

        let mut single = App::new(Scene::Single);
        press(&mut single, 'o');
        single.input(Key::Down);
        single.input(confirm);
        assert!(screen(&single).contains("Singapore / trojan   Saved"));
    }
}

#[test]
fn protocol_guidance_follows_the_cursor_in_both_layouts() {
    for (zh, hy2, trojan, stream, tcp) in [
        (
            true,
            "适合并行下载",
            "网络限制 UDP 时可选。",
            "其他流仍可继续。",
            "重传完成。",
        ),
        (
            false,
            "Parallel downloads",
            "Try this if UDP is blocked.",
            "stall other streams.",
            "delay later data.",
        ),
    ] {
        let ui = Ui { zh, ..ui() };
        let mut tiny = App::new(Scene::Sbc);
        let node = snapshot(&tiny, &ui, 32, 16).unwrap();
        assert!(node.lines().any(|s| s.ends_with("QUIC / UDP")));
        assert!(node.lines().any(|s| s.ends_with("TCP + TLS")));
        tiny.input(Key::Right);
        assert!(snapshot(&tiny, &ui, 32, 16).unwrap().contains(hy2));

        for width in [60, 76] {
            let frame = |app: &App| snapshot(app, &ui, width, 20).unwrap();
            let mut app = App::new(Scene::Sbc);
            let node = frame(&app);
            for text in [hy2, trojan, "QUIC / UDP", "TCP + TLS"] {
                assert!(node.contains(text), "{node}");
            }
            app.input(Key::Right);
            let first = frame(&app);
            assert!(first.contains(hy2) && !first.contains(trojan));
            assert_eq!(first.contains(stream), width == 76);
            app.input(Key::Down);
            let second = frame(&app);
            assert!(second.contains(trojan) && !second.contains(hy2));
            assert_eq!(second.contains(tcp), width == 76);
            press(&mut app, 'd');
            assert!(!frame(&app).contains(trojan));
            app.input(Key::Up);
            assert!(frame(&app).contains(hy2) && app.busy());
            app.now += 15;
            assert_eq!(frame(&app), first);
        }
    }
}

#[test]
fn browsing_and_probing_are_not_switching() {
    let mut app = App::new(Scene::Sbc);
    let start = screen(&app);
    assert!(start.contains("▸  Tokyo") && !start.contains("48 ms"));
    press(&mut app, 'p');
    assert!(screen(&app).contains("0/4"));
    app.now += 20;
    let probed = screen(&app);
    assert!(probed.contains("48 ms"));
    assert_eq!(probed.find("▸"), start.find("▸"));
    press(&mut app, 'd');
    assert!(app.busy());
    assert!(screen(&app).contains("Singapore / hysteria2"));
    app.input(Key::Right);
    app.input(Key::Down);
    app.now += 20;
    let other = screen(&app);
    assert!(other.contains("Tokyo / trojan") && !other.contains("GitHub"));
    press(&mut app, 'v');
    let done = screen(&app);
    assert!(done.contains("Singapore / hysteria2"));
    assert!(done.contains("YouTube") && done.contains("Timeout") && done.contains("20 MB"));
    assert!(!done.contains("Mbps"));
    app.input(Key::Esc);
    press(&mut app, 's');
    assert!(app.busy());
    app.now += 30;
    assert!(screen(&app).contains("86.4 Mbps"));
    app.input(Key::Enter);
    let switched = screen(&app);
    assert!(switched.contains("● On  [o Turn off]   Tokyo / trojan"));
    assert!(!switched.contains("86.4 Mbps"));
}

#[test]
fn standalone_download_does_not_invent_site_or_ip_results() {
    let mut app = App::new(Scene::Single);
    press(&mut app, 's');
    app.now += 30;
    let view = screen(&app);
    assert!(view.contains("86.4 Mbps") && !view.contains("GitHub") && !view.contains("203.0.113"));
}

#[test]
fn narrow_summary_and_details_do_not_lose_the_selected_path() {
    let mut app = App::new(Scene::Diagnosis);
    let small = |app: &App| snapshot(app, &ui(), 60, 20).unwrap();
    let before = small(&app);
    assert!(before.contains("34 ms   Sites 2/3") && before.contains("v Details"));
    assert!(before.contains("q Quit"));
    press(&mut app, 'v');
    assert!(small(&app).contains("YouTube"));
    app.input(Key::Esc);
    assert_eq!(small(&app), before);
}

#[test]
fn only_reopening_tun_asks_for_the_capture_mode() {
    let mut app = App::new(Scene::Sbc);
    press(&mut app, 'o');
    assert!(screen(&app).contains("○ Off  [o Turn on]   Singapore / hysteria2   Saved"));
    press(&mut app, 'o');
    assert!(app.modal.is_none());
    press(&mut app, 'm');
    for _ in 0..3 {
        app.input(Key::Down);
    }
    app.input(Key::Enter);
    app.input(Key::Down);
    app.input(Key::Enter);
    assert!(screen(&app).contains("TUN · Rule"));
    press(&mut app, 'o');
    press(&mut app, 'o');
    assert!(app.modal == Some(Modal::Mode));
    app.input(Key::Esc);
    assert!(screen(&app).contains("○ Off  [o Turn on]   Singapore / hysteria2   Saved"));
}

#[test]
fn account_edit_can_be_kept_discarded_or_saved_in_memory() {
    let mut app = App::new(Scene::Account);
    let draft = screen(&app);
    assert!(draft.contains("+ jp-edge"));
    app.input(Key::Esc);
    assert!(screen(&app).contains("▸  Keep editing"));
    app.input(Key::Enter);
    assert_eq!(screen(&app), draft);
    app.input(Key::Esc);
    app.input(Key::Down);
    app.input(Key::Enter);
    assert!(screen(&app).contains("○  jp-edge"));
    press(&mut app, 'e');
    press(&mut app, ' ');
    app.input(Key::Enter);
    assert!(screen(&app).contains("●  jp-edge"));
    app.input(Key::Esc);
    let all = screen(&app);
    assert!(all.contains("All users") && all.contains("▸  alex") && all.contains("3 / 4"));
    app.input(Key::Esc);
    assert!(screen(&app).contains("Fleet"));
}

#[test]
fn account_navigation_restores_node_filter_cursor_and_columns() {
    let mut app = App::new(Scene::Sbm);
    press(&mut app, 'v');
    app.input(Key::Down);
    let fleet = screen(&app);
    assert!(fleet.contains("State") && fleet.contains("▸  sg-edge"));
    press(&mut app, 'l');
    press(&mut app, 'j');
    let users = screen(&app);
    assert!(users.contains("sg-edge  /  Authorized"));
    assert!(users.contains("alex") && users.contains("▸  mei") && !users.contains("sam"));
    assert!(users.contains("4.8 GB"));
    app.input(Key::Right);
    assert!(screen(&app).contains("Global accounts  /  mei"));
    press(&mut app, 'e');
    assert!(screen(&app).contains("▸  ●  sg-edge"));
    press(&mut app, 'h');
    app.input(Key::Left);
    assert_eq!(screen(&app), users);
    app.input(Key::Esc);
    assert_eq!(screen(&app), fleet);
    press(&mut app, 'a');
    let all = screen(&app);
    assert!(all.contains("All users") && all.contains("sam"));
    app.input(Key::Left);
    assert_eq!(screen(&app), fleet);
}

#[test]
fn revocation_edits_the_global_user_not_the_filtered_row() {
    let mut app = App::new(Scene::Accounts);
    app.input(Key::Down);
    assert!(screen(&app).contains("▸  sam"));
    app.input(Key::Enter);
    press(&mut app, 'e');
    press(&mut app, ' ');
    assert!(screen(&app).contains("− hk-portal"));
    app.input(Key::Enter);
    assert!(screen(&app).contains("Global accounts  /  sam"));
    press(&mut app, 'h');
    let remaining = screen(&app);
    assert!(remaining.contains("▸  alex") && !remaining.contains("sam"));
    press(&mut app, 'h');
    press(&mut app, 'a');
    app.input(Key::Down);
    assert!(screen(&app).contains("▸  mei") && screen(&app).contains("2 / 4"));
    app.input(Key::Down);
    press(&mut app, ' ');
    assert!(screen(&app).contains("○  hk-portal") && screen(&app).contains("●  us-edge"));
}

#[test]
fn an_empty_filter_does_not_open_an_unrelated_account() {
    let mut app = App::new(Scene::Sbm);
    for key in ['j', 'j', 'l', 'l', 'e', ' '] {
        press(&mut app, key);
    }
    app.input(Key::Enter);
    app.input(Key::Esc);
    let empty = screen(&app);
    assert!(empty.contains("No authorized users") && !empty.contains("▸"));
    app.input(Key::Down);
    app.input(Key::Right);
    app.input(Key::Enter);
    assert_eq!(screen(&app), empty);
    app.input(Key::Left);
    assert!(screen(&app).contains("▸  jp-edge"));
    press(&mut app, 'a');
    assert!(screen(&app).contains("mei"));
}

#[test]
fn empty_grants_cannot_be_saved_and_left_respects_dirty_drafts() {
    let mut app = App::new(Scene::Sbm);
    for key in ['a', 'l', 'e', ' ', 'j', ' '] {
        press(&mut app, key);
    }
    let invalid = screen(&app);
    assert!(invalid.contains("Keep at least one node") && !invalid.contains("↵ Save"));
    app.input(Key::Enter);
    assert_eq!(screen(&app), invalid);
    for key in [Key::Char('h'), Key::Left, Key::Esc] {
        app.input(key);
        assert!(screen(&app).contains("▸  Keep editing"));
        app.input(Key::Enter);
        assert_eq!(screen(&app), invalid);
    }
}

#[test]
fn fleet_and_account_views_keep_hints_close_in_tall_terminals() {
    for scene in [Scene::Sbm, Scene::Accounts, Scene::Account, Scene::Progress] {
        for width in [60, 76, 120] {
            let app = App::new(scene);
            let frame = snapshot(&app, &ui(), width, 40).unwrap();
            let lines: Vec<_> = frame.lines().collect();
            let last = lines.iter().rposition(|row| !row.is_empty()).unwrap();
            assert!(last < 16, "{frame}");
            assert!(
                !lines[last - 2].is_empty() && lines[last - 1].is_empty(),
                "{frame}"
            );
        }
    }
}

#[test]
fn deployment_is_portal_only_and_return_does_not_cancel_it() {
    let mut app = App::new(Scene::Sbm);
    app.input(Key::Down);
    press(&mut app, 'd');
    assert!(screen(&app).contains("Deploy · portal only"));
    app.input(Key::Enter);
    assert!(!app.busy());
    app.input(Key::Esc);
    app.input(Key::Up);
    press(&mut app, 'd');
    assert!(screen(&app).contains("▸  Cancel"));
    app.input(Key::Enter);
    assert!(!app.busy());
    press(&mut app, 'd');
    app.input(Key::Down);
    app.input(Key::Enter);
    assert!(app.busy());
    app.input(Key::Esc);
    assert!(app.busy());
    assert!(screen(&app).contains("Fleet"));
    press(&mut app, 'v');
    assert!(screen(&app).contains("hk-portal 1/6"));
    press(&mut app, 'd');
    app.now += 61;
    let near_end = snapshot(&app, &ui(), 60, 14).unwrap();
    assert!(near_end.contains("Record deployment"), "{near_end}");
    app.input(Key::Left);
    app.now += 100;
    assert!(screen(&app).contains("0.4.0"));
    press(&mut app, 'd');
    assert!(screen(&app).contains("Complete · dep-15"));
}
