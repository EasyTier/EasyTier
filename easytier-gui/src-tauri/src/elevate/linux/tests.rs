use super::{Command, StdCommand};
use std::collections::HashMap;

fn assert_command(parent: &[(&str, &str)], explicit: &[(&str, &str)], assignments: &[&str]) {
    let env: HashMap<_, _> = parent.iter().copied().collect();
    let mut child = StdCommand::new("/opt/EasyTier GUI");
    child
        .args(["--config", "my config"])
        .envs(explicit.iter().copied());
    let command = Command::new(child)
        .elevated_command_with_env(|key| env.get(key).map(|value| value.to_string()))
        .unwrap();

    let mut expected = vec!["--disable-internal-agent"];
    if !assignments.is_empty() {
        expected.push("env");
        expected.extend_from_slice(assignments);
    }
    expected.extend(["/opt/EasyTier GUI", "--config", "my config"]);
    assert_eq!(command.get_program(), "pkexec");
    assert_eq!(command.get_args().collect::<Vec<_>>(), expected, "{env:?}");
}

#[test]
fn prefers_wayland_with_an_absolute_socket_and_keeps_x11() {
    assert_command(
        &[
            ("WAYLAND_DISPLAY", "wayland-1"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("XDG_SESSION_TYPE", "wayland"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("DISPLAY", ":0"),
            ("XAUTHORITY", "/home/user/.Xauthority"),
            ("HOME", "/home/user"),
        ],
        &[],
        &[
            "DISPLAY=:0",
            "XAUTHORITY=/home/user/.Xauthority",
            "HOME=/home/user",
            "WAYLAND_DISPLAY=/run/user/1000/wayland-1",
            "GDK_BACKEND=wayland,x11",
        ],
    );
    assert_command(
        &[("WAYLAND_DISPLAY", "/tmp/wayland-2")],
        &[],
        &["WAYLAND_DISPLAY=/tmp/wayland-2", "GDK_BACKEND=wayland,x11"],
    );
}

#[test]
fn keeps_x11_for_explicit_x11_or_unresolved_wayland() {
    let runtime = ("XDG_RUNTIME_DIR", "/run/user/1000");
    let relative = ("WAYLAND_DISPLAY", "wayland-1");
    let absolute = ("WAYLAND_DISPLAY", "/tmp/wayland-1");
    for mut parent in [
        vec![runtime],
        vec![("WAYLAND_DISPLAY", ""), runtime],
        vec![relative],
        vec![relative, ("XDG_RUNTIME_DIR", "")],
        vec![relative, ("XDG_RUNTIME_DIR", "relative")],
        vec![absolute, ("XDG_SESSION_TYPE", "x11")],
        vec![absolute, ("GDK_BACKEND", "x11")],
    ] {
        parent.push(("DISPLAY", ":0"));
        assert_command(&parent, &[], &["DISPLAY=:0"]);
    }
}

#[test]
fn appends_explicit_overrides_and_only_uses_env_for_assignments() {
    assert_command(&[], &[], &[]);
    assert_command(
        &[],
        &[("EASYTIER_GUI_USER_TRAY", "stdio-v1")],
        &["EASYTIER_GUI_USER_TRAY=stdio-v1"],
    );
}

#[test]
fn preserves_explicit_gdk_backend_order() {
    let wayland = [
        ("WAYLAND_DISPLAY", "wayland-1"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
    ];
    for backend in ["x11,wayland", "wayland"] {
        let mut parent = wayland.to_vec();
        parent.push(("GDK_BACKEND", backend));
        assert_command(
            &parent,
            &[],
            &[
                "WAYLAND_DISPLAY=/run/user/1000/wayland-1",
                &format!("GDK_BACKEND={backend}"),
            ],
        );
    }

    // An explicit x11-only backend opts out of the Wayland path entirely.
    let mut x11_only = wayland.to_vec();
    x11_only.push(("GDK_BACKEND", "x11"));
    x11_only.push(("DISPLAY", ":0"));
    assert_command(&x11_only, &[], &["DISPLAY=:0"]);
}
