// Exercise the real launcher, including argument handling before clap has
// accepted a command. No registry, kernel boot or fixture image is required.
use super::KAKUJI_BIN;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

fn preview(format: &str, args: &[&str]) -> anyhow::Result<String> {
    let dir = tempfile::tempdir()?;
    let output = Command::new(KAKUJI_BIN)
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("TMPDIR", dir.path().join("does-not-exist"))
        .env("KAKUJI_USE_CURL", "1")
        .env("PATH", dir.path())
        .env("API_TOKEN", "sentinel_77_from_environment")
        .arg(format)
        .args(args)
        .output()?;
    assert!(output.status.success(), "{args:?} {output:?}");
    assert!(output.stderr.is_empty(), "{args:?} {output:?}");
    assert!(fs::read_dir(dir.path())?.next().is_none(), "{args:?}");
    let report = String::from_utf8(output.stdout)?;
    assert!(!report.contains("sentinel_77_"), "{report}");
    Ok(report)
}

fn json_report(args: &[&str]) -> anyhow::Result<Value> {
    let raw = preview("--show-policy=json", args)?;
    let report: Value = serde_json::from_str(&raw)?;
    assert_eq!(report["schema"], 1);
    assert_eq!(report["platform"], std::env::consts::OS);
    let entries = report["entries"].as_array().unwrap();
    assert!(!entries.is_empty(), "{args:?}");
    for e in entries {
        for key in ["subject", "operation", "reason", "condition", "lifetime"] {
            assert!(e[key].as_str().is_some_and(|v| !v.is_empty()), "{e}");
        }
        assert!(e["target"].is_object(), "{e}");
    }
    Ok(report)
}

#[test]
fn every_public_command_can_be_explained_offline() -> anyhow::Result<()> {
    for args in [
        &["run", "--control", "stdio:", "--idle"][..],
        &["prepare", "-o", "output", "missing.tar"],
        &["exec", "./absent.sock", "sentinel_77_argument"],
        &["control", "spec", "--json"],
        &["pull", "--image", "alpine:3"],
        &[
            "container",
            "build",
            "-t",
            "project",
            "--build-arg",
            "VAR=sentinel_77_build",
            ".",
        ],
        &[
            "container",
            "run",
            "--env-file",
            "absent",
            "--name",
            "project",
            "alpine",
            "sentinel_77_entry",
            "--show-policy",
        ],
        &["container", "pull", "ghcr.io/example/project"],
        &["container", "load", "-i", "missing.tar"],
        &["container", "save", "-o", "output", "project"],
        &["container", "images"],
        &["container", "rmi", "project"],
        &["container", "ps"],
        &["container", "exec", "project", "sentinel_77_script"],
        &["container", "stop", "project"],
        &["container", "cp", "project:/guest", "./output"],
    ] {
        let command = if matches!(args[0], "container" | "control") {
            args[..2].join(" ")
        } else {
            args[0].to_string()
        };
        let report = json_report(args)?;
        assert_eq!(report["command"], command);
        let text = preview("--show-policy", args)?;
        assert!(text.contains(&format!("kakuji {command} ")), "{text}");
        if args[0] == "container" {
            let mut alias = args.to_owned();
            alias[0] = "cont";
            assert_eq!(json_report(&alias)?, report);
        }
    }
    Ok(())
}

fn entries<'a>(report: &'a Value, operation: &'a str) -> impl Iterator<Item = &'a Value> {
    report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(move |entry| entry["operation"] == operation)
}

#[test]
fn registry_authority_is_separate_from_guest_network_access() -> anyhow::Result<()> {
    for (policy, expected) in [
        ("never", None),
        ("missing", Some("image_missing")),
        ("always", Some("always")),
    ] {
        let report = json_report(&["run", "--image", "--pull", policy, "alpine:3"])?;
        assert_eq!(
            entries(&report, "registry.pull").count(),
            usize::from(expected.is_some())
        );
        if let Some(condition) = expected {
            let fetch = entries(&report, "registry.pull").next().unwrap();
            assert_eq!(fetch["subject"], "kakuji");
            assert_eq!(fetch["condition"], condition);
            assert_eq!(fetch["target"]["registry"], "registry-1.docker.io");
        } else {
            assert!(!report.to_string().contains("registry."));
        }
        let guest = entries(&report, "network.outbound").next().unwrap();
        assert_eq!(guest["subject"], "guest");
        assert_eq!(guest["target"]["protocols"], json!([]));
        assert!(entries(&report, "session.register").next().is_none());
    }
    let report = json_report(&["cont", "run", "--pull", "never", "alpine"])?;
    assert_eq!(entries(&report, "session.register").count(), 1);
    Ok(())
}

#[test]
fn build_step_resources_are_conditional_and_separate_from_the_base_image() -> anyhow::Result<()> {
    // No Dockerfile exists here. Describing RUN must not depend on reading it.
    let args = ["cont", "build", "--pull", "-t", "demo", "missing"];
    let build = json_report(&args)?;
    let run = json_report(&["run", "app.tar"])?;
    assert_eq!(entries(&build, "registry.pull").count(), 1);
    assert_eq!(entries(&build, "share").count(), 0);
    for operation in ["disk.temporary", "memory", "network.outbound"] {
        let mut steps = entries(&build, operation);
        let step = steps.next().unwrap();
        assert!(steps.next().is_none());
        assert_eq!(step["condition"], "dockerfile_run");
        assert_eq!(step["lifetime"], "build_step");
        assert_eq!(
            step["target"],
            entries(&run, operation).next().unwrap()["target"]
        );
    }
    let disk = &entries(&build, "disk.temporary").next().unwrap()["target"];
    assert_eq!(disk["bytes"], 64_u64 << 30);
    assert_eq!(disk["filesystem"], "ext4");
    assert_eq!(disk["sparse"], true);
    assert_eq!(
        entries(&build, "network.outbound").next().unwrap()["target"]["protocols"],
        json!([])
    );
    assert_eq!(
        entries(&build, "build.run").next().unwrap()["target"]["context_mounted"],
        false
    );
    let text = preview("--show-policy", &args)?;
    assert!(
        text.contains("sparse ext4 disk (64 GiB) for each RUN step"),
        "{text}"
    );
    Ok(())
}

#[test]
fn destinations_keep_their_own_protocol_port_and_scope() -> anyhow::Result<()> {
    let report = json_report(&[
        "run",
        "--allow-tcp",
        "*.Example.test:443",
        "--allow-udp",
        "192.0.2.0/24:53",
        "--port",
        "guest:443=host:8080/udp",
        "--port",
        "0=80",
        "app.tar",
    ])?;
    let rules: Vec<_> = entries(&report, "network.outbound")
        .map(|e| e["target"].clone())
        .collect();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["protocols"], json!(["tcp"]));
    assert_eq!(rules[0]["port"], 443);
    assert_eq!(
        rules[0]["destination"],
        json!({"kind":"name","domain":"example.test","scope":"child"})
    );
    assert_eq!(rules[1]["protocols"], json!(["udp"]));
    assert_eq!(rules[1]["port"], 53);
    assert_eq!(
        rules[1]["destination"],
        json!({"kind":"ipv4","address":"192.0.2.0","prefix":24})
    );
    let target = entries(&report, "port.forward").next().unwrap();
    assert_eq!(target["subject"], "guest");
    assert_eq!(target["target"]["host"], "127.0.0.1:8080");
    assert_eq!(target["target"]["protocol"], "udp");
    let listener = entries(&report, "port.listen").next().unwrap();
    assert_eq!(listener["target"]["host"], "127.0.0.1:0");
    assert_eq!(listener["target"]["auto_port"], true);
    let publish = json_report(&["cont", "run", "-p", "80", "image"])?;
    assert_eq!(
        entries(&publish, "port.listen").next().unwrap()["target"]["host"],
        "0.0.0.0:0"
    );
    Ok(())
}

#[test]
fn path_overlap_does_not_merge_roles_or_permissions() -> anyhow::Result<()> {
    let args = [
        "run",
        "--mount",
        "./project=/ro",
        "--mount-rw",
        "./project=/rw",
        "--event-log",
        "./project/events",
        "--control",
        "stdio:",
        "--env",
        "API_TOKEN",
        "--env",
        "OTHER=sentinel_77_literal",
        "app.tar",
        "--",
        "sentinel_77_command",
        "--show-policy",
    ];
    preview("--show-policy", &args)?;
    let report = json_report(&args)?;
    let routes: Vec<_> = entries(&report, "share")
        .map(|e| e["target"].clone())
        .collect();
    assert_eq!(
        routes,
        [
            json!({"host_path":"./project","guest_path":"/ro","access":"read"}),
            json!({"host_path":"./project","guest_path":"/rw","access":"read_write"})
        ]
    );
    assert_eq!(
        entries(&report, "event_log.create").next().unwrap()["subject"],
        "kakuji"
    );
    assert_eq!(
        entries(&report, "control.stdio").next().unwrap()["subject"],
        "client"
    );
    let inherited: Vec<_> = entries(&report, "environment.inherit")
        .map(|e| e["target"]["name"].clone())
        .collect();
    assert_eq!(inherited, [json!("API_TOKEN")]);
    assert!(entries(&report, "session.register").next().is_none());
    Ok(())
}

#[test]
fn preview_does_not_consume_input_or_publish_files() -> anyhow::Result<()> {
    for command in [
        &["prepare", "-", "-o", "out"][..],
        &["cont", "load"],
        &["cont", "build", "-t", "project", "-"],
        &[
            "run",
            "--control",
            "stdio:",
            "--event-log",
            "events",
            "--profile",
            "profile",
            "--disk-file",
            "upper",
            "--idle",
        ],
    ] {
        let dir = tempfile::tempdir()?;
        let mut input = tempfile::tempfile()?;
        use std::io::Seek;
        input.write_all(b"unread")?;
        input.rewind()?;
        let output = Command::new(KAKUJI_BIN)
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .arg("--show-policy=json")
            .args(command)
            .stdin(Stdio::from(input.try_clone()?))
            .output()?;
        assert!(output.status.success(), "{output:?}");
        let _: Value = serde_json::from_slice(&output.stdout)?;
        let mut contents = String::new();
        input.read_to_string(&mut contents)?;
        assert_eq!(contents, "unread");
        assert!(fs::read_dir(dir.path())?.next().is_none());
    }
    Ok(())
}

#[test]
fn raw_paths_are_lossless_and_do_not_inject_text_lines() -> anyhow::Result<()> {
    use std::ffi::OsStr;
    let bytes = b"a\n\x1bb\xff";
    let run = |format| {
        Command::new(KAKUJI_BIN)
            .args([format, "prepare"])
            .arg(OsStr::from_bytes(bytes))
            .output()
    };
    let raw = run("--show-policy=json")?;
    let report: Value = serde_json::from_slice(&raw.stdout)?;
    assert_eq!(
        entries(&report, "image.read").next().unwrap()["target"]["path"],
        json!({"unix_bytes":bytes})
    );
    let text = String::from_utf8(run("--show-policy")?.stdout)?;
    assert!(!text.contains('\x1b'));
    let quoted = format!("{:?}", OsStr::from_bytes(bytes));
    assert!(text.contains(&quoted), "{text}");
    Ok(())
}

#[test]
fn invalid_preview_never_runs_or_quotes_rejected_arguments() -> anyhow::Result<()> {
    for args in [
        &[
            "run",
            "--image",
            "https://sentinel_77_invalid.example/app?secret",
        ][..],
        &[
            "cont",
            "run",
            "https://sentinel_77_invalid.example/app?secret",
        ],
        &["run", "--mount", "sentinel_77_malformed", "app.tar"],
        &["run", "--event-log", "/", "app.tar"],
        &["run", "--profile", "out/", "app.tar"],
        &["run", "--disk-file", "out/.", "app.tar"],
        &[
            "run",
            "--event-log",
            "./shared",
            "--disk-file",
            "shared",
            "app.tar",
        ],
        &[
            "run",
            "--profile",
            "shared",
            "--event-log",
            "./shared",
            "app.tar",
        ],
        &["run", "--mount", "a=/a", "--mount-rw", "b=/a/b", "app.tar"],
        &[
            "run",
            "--env",
            "K=sentinel_77_value",
            "--allow-net",
            "*",
            "app.tar",
        ],
        &["pull", "--image", "repo:sentinel_77?secret"],
        &["run", "--control", "stdio:", "--tty", "app.tar"],
        &["exec", "http://127.0.0.1:8080", "sentinel_77_cmd"],
        &["exec", "stdio:", "sentinel_77_cmd"],
        &["__run-worker"],
        &["__prepare-worker"],
    ] {
        let result = Command::new(KAKUJI_BIN)
            .arg("--show-policy=json")
            .args(args)
            .output()?;
        assert_eq!(result.status.code(), Some(2), "{args:?} {result:?}");
        assert!(result.stdout.is_empty(), "{result:?}");
        let message = String::from_utf8(result.stderr)?;
        assert!(
            !message.is_empty() && !message.contains("sentinel_77"),
            "{message}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_report_write_error_never_falls_back_to_execution() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let output = Command::new(KAKUJI_BIN)
        .current_dir(dir.path())
        .args(["--show-policy", "prepare", "-o", "result"])
        .stdin(Stdio::piped())
        .stdout(fs::File::options().write(true).open("/dev/full")?)
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("Writing the host access report"));
    assert!(fs::read_dir(dir.path())?.next().is_none());
    Ok(())
}

#[test]
fn session_access_depends_on_the_host_operation_and_selected_container() -> anyhow::Result<()> {
    let list = json_report(&["cont", "ps"])?;
    assert_eq!(list, json_report(&["cont", "ps", "-q", "--no-trunc"])?);
    assert_eq!(entries(&list, "session.list").count(), 1);
    assert_eq!(entries(&list, "session.connect").count(), 0);

    let stop = json_report(&["cont", "stop", "one", "two"])?;
    assert_eq!(
        stop,
        json_report(&["cont", "stop", "-t", "1", "one", "two"])?
    );
    assert_eq!(entries(&stop, "session.directory").count(), 1);
    assert_eq!(entries(&stop, "session.connect").count(), 0);
    assert_eq!(entries(&stop, "control.guest").count(), 0);
    assert_eq!(
        entries(&stop, "session.stop")
            .map(|e| e["target"]["container"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["one", "two"]
    );

    let upload = json_report(&["cont", "cp", "./source", "one:/sentinel_77_guest"])?;
    assert_eq!(
        upload,
        json_report(&["cont", "cp", "./source", "one:/other"])?
    );
    let download = json_report(&["cont", "cp", "two:/other", "./source"])?;
    for (report, name, permission) in [(&upload, "one", "read"), (&download, "two", "publish")] {
        let copy = &entries(report, "copy").next().unwrap()["target"];
        assert_eq!(copy["host_access"], permission);
        assert_eq!(copy["host_path"], "./source");
        assert_eq!(copy["container"], name);
        assert!(copy.get("guest_path").is_none());
        let connection = entries(report, "session.connect").next().unwrap();
        assert_eq!(connection["target"]["container"], name);
        assert_eq!(entries(report, "session.register").count(), 0);
        assert_eq!(entries(report, "session.stop").count(), 0);
    }

    let direct = json_report(&["exec", "./endpoint", "command"])?;
    assert_eq!(entries(&direct, "session.directory").count(), 0);
    Ok(())
}

#[test]
fn guest_only_choices_do_not_expand_host_access() -> anyhow::Result<()> {
    let original = json_report(&["run", "app.tar"])?;
    // A guest /dev/kvm requires the software CPU even on Apple silicon.
    assert_eq!(
        json_report(&["run", "--kvm", "app.tar"])?,
        json_report(&["run", "--no-host-hvf", "app.tar"])?
    );
    for options in [
        &["run", "--minimal-devices", "app.tar"][..],
        &["run", "-e", "API_TOKEN=sentinel_77_literal", "app.tar"],
        &[
            "run",
            "app.tar",
            "--",
            "sh",
            "--show-policy=json",
            "sentinel_77_command",
        ],
    ] {
        assert_eq!(json_report(options)?, original, "{options:?}");
    }
    let inherited = json_report(&["run", "-e", "API_TOKEN", "app.tar"])?;
    assert_eq!(entries(&inherited, "environment.inherit").count(), 1);
    assert_eq!(entries(&original, "environment.inherit").count(), 0);
    Ok(())
}

#[test]
fn hvf_preview_distinguishes_required_conditional_and_disabled_access() -> anyhow::Result<()> {
    for args in [
        &["run", "--no-host-hvf", "app.tar"][..],
        &["run", "--kvm", "app.tar"],
        &["run", "--profile", "p.jsonl", "app.tar"],
        &["run", "--memory", "65540K", "app.tar"],
        &["cont", "run", "alpine"],
        &["cont", "build", "-t", "demo", "."],
    ] {
        assert_eq!(
            entries(&json_report(args)?, "cpu.hvf").count(),
            0,
            "{args:?}"
        );
    }
    let automatic = json_report(&["run", "app.tar"])?;
    let mut operations = entries(&automatic, "cpu.hvf");
    if cfg!(host_hvf) {
        let entry = operations.next().unwrap();
        assert_eq!(entry["condition"], "hvf_available");
        assert_eq!(entry["target"]["framework"], "Hypervisor.framework");
        let text = preview("--show-policy", &["run", "app.tar"])?;
        assert!(text.contains("Hypervisor.framework if available"), "{text}");
        let required = json_report(&["run", "--host-hvf", "app.tar"])?;
        assert_eq!(
            entries(&required, "cpu.hvf").next().unwrap()["condition"],
            "always"
        );
    }
    assert!(operations.next().is_none());
    Ok(())
}

#[test]
fn both_cli_syntaxes_select_the_same_host_share() -> anyhow::Result<()> {
    for (option, mode) in [("--mount", "ro"), ("--mount-rw", "rw")] {
        let plain = json_report(&["run", option, "./data=/data", "app.tar"])?;
        let cont = json_report(&[
            "cont",
            "run",
            "-v",
            &format!("./data:/data:{mode}"),
            "alpine",
        ])?;
        let shared = entries(&plain, "share").next().unwrap();
        let volume = entries(&cont, "share").next().unwrap();
        assert_eq!(shared["target"], volume["target"]);
        assert_eq!(shared["subject"], "guest");
        assert_eq!(volume["subject"], "guest");
    }
    Ok(())
}

#[test]
fn exec_can_merge_guest_output_without_allocating_a_host_pty() -> anyhow::Result<()> {
    for (args, stderr, host_pty) in [
        (&["exec", "--tty", "./sock", "sh"][..], "host_stdout", false),
        (&["exec", "--no-tty", "./sock", "sh"], "host_stderr", false),
        (
            &["exec", "./sock", "sh"],
            "host_stdout_if_pty_else_host_stderr",
            false,
        ),
        (&["cont", "exec", "-t", "demo", "id"], "host_stdout", false),
        (&["cont", "run", "-t", "alpine"], "host_stdout", true),
        (&["run", "--tty", "app.tar"], "host_stdout", true),
    ] {
        let report = json_report(args)?;
        let streams = &entries(&report, "stdio").next().unwrap()["target"];
        assert_eq!(streams["stderr"], stderr, "{args:?}");
        assert_eq!(entries(&report, "pty").count(), usize::from(host_pty));
    }
    Ok(())
}

#[test]
fn only_interactive_container_ttys_require_host_stdin_to_be_a_terminal() -> anyhow::Result<()> {
    for (args, required) in [
        (&["cont", "run", "-it", "alpine", "sh"][..], true),
        (&["cont", "exec", "-it", "demo", "sh"], true),
        (&["cont", "run", "-t", "alpine", "sh"], false),
        (&["cont", "exec", "-i", "demo", "sh"], false),
        (&["run", "--tty", "app.tar", "sh"], false),
        (&["exec", "--tty", "./sock", "sh"], false),
    ] {
        let report = json_report(args)?;
        let streams = &entries(&report, "stdio").next().unwrap()["target"];
        assert_eq!(
            streams["require_tty_input"].as_bool().unwrap_or(false),
            required,
            "{args:?}"
        );
        let text = preview("--show-policy", args)?;
        assert_eq!(
            text.contains("Host stdin must be a terminal"),
            required,
            "{args:?}"
        );
    }
    Ok(())
}

#[test]
fn protocol_stdout_explains_the_conditional_stderr_redirect() -> anyhow::Result<()> {
    for args in [
        &[
            "run",
            "--control",
            "stdio:",
            "--event-log",
            "/dev/stderr",
            "app.tar",
        ][..],
        &["prepare", "app.tar"],
        &["cont", "save", "alpine"],
    ] {
        let report = json_report(args)?;
        let redirect = entries(&report, "stderr.redirect").next().unwrap();
        assert_eq!(redirect["condition"], "stderr_shares_stdout_destination");
        assert_eq!(redirect["target"]["path"], "/dev/null");
    }
    let ordinary = json_report(&["run", "--event-log", "/dev/stderr", "app.tar"])?;
    assert_eq!(entries(&ordinary, "stderr.redirect").count(), 0);
    assert_eq!(entries(&ordinary, "event_log.stderr").count(), 1);
    Ok(())
}

#[test]
fn gui_and_unix_control_show_the_actual_host_endpoints() -> anyhow::Result<()> {
    let report = json_report(&[
        "run",
        "--gui",
        "0",
        "--control",
        "./control.sock",
        "app.tar",
    ])?;
    let gui = &entries(&report, "gui.listen").next().unwrap()["target"];
    assert_eq!(gui["transport"], "tcp");
    assert_eq!(gui["protocols"], json!(["http", "websocket"]));
    assert_eq!(gui["bind"], "127.0.0.1:0");
    assert_eq!(gui["clipboard"]["text"], "bidirectional");
    assert_eq!(gui["audio"]["direction"], "guest_to_viewer");
    assert_eq!(gui["audio"]["when"], "viewer_requests_playback");
    let control = &entries(&report, "control.listen").next().unwrap()["target"];
    assert_eq!(control["mode"], "0600");
    assert_eq!(control["remove_on_close"], true);
    #[cfg(target_os = "linux")]
    assert_eq!(control["chmod_via"], "/proc/self/fd");
    Ok(())
}

#[test]
fn display_size_and_density_leave_the_listener_permissions_unchanged() -> anyhow::Result<()> {
    for endpoint in ["--gui", "--vnc", "--rdp"] {
        let original = json_report(&["run", endpoint, "0", "app.tar"])?;
        let fixed = json_report(&[
            "run",
            endpoint,
            "0",
            "--display-size",
            "2560x1440",
            "--display-density",
            "2",
            "app.tar",
        ])?;
        assert_eq!(fixed, original);
    }
    Ok(())
}

#[test]
fn rdp_adds_only_the_requested_tls_listener() -> anyhow::Result<()> {
    let baseline = json_report(&["run", "app.tar"])?;
    for (value, bind, automatic) in [
        ("0", "127.0.0.1:0", true),
        ("3389", "127.0.0.1:3389", false),
        ("[::1]:0", "[::1]:0", true),
        ("192.0.2.7:3390", "192.0.2.7:3390", false),
        ("0.0.0.0:0", "0.0.0.0:0", true),
        ("[::]:3389", "[::]:3389", false),
    ] {
        let args = ["run", "--rdp", value, "app.tar"];
        let mut report = json_report(&args)?;
        assert_eq!(entries(&report, "gui.listen").count(), 1);
        let rdp = entries(&report, "gui.listen").next().unwrap();
        assert_eq!(rdp["subject"], "client");
        assert_eq!(rdp["reason"], "--rdp");
        assert_eq!(
            rdp["target"],
            json!({
                "bind": bind, "auto_port": automatic, "transport": "tcp",
                "protocols": ["rdp"], "authentication": "none", "encryption": "tls",
                "certificate": "ephemeral_self_signed",
            })
        );
        report["entries"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["operation"] != "gui.listen");
        assert_eq!(report, baseline);
        let text = preview("--show-policy", &args)?;
        assert!(text.contains(&format!("Serve RDP on {bind}/tcp")));
        assert_eq!(text.contains("OS-assigned port"), automatic);
        assert!(text.contains("TLS with a temporary self-signed certificate"));
        assert!(text.contains("Anyone who can connect can view and control the guest"));
    }
    Ok(())
}

#[test]
fn vnc_exposes_only_the_requested_display_listener() -> anyhow::Result<()> {
    for (value, bind, automatic) in [
        ("0", "127.0.0.1:0", true),
        ("5900", "127.0.0.1:5900", false),
        ("[::1]:0", "[::1]:0", true),
        ("192.0.2.7:5901", "192.0.2.7:5901", false),
    ] {
        let args = ["run", "--vnc", value, "app.tar"];
        let report = json_report(&args)?;
        let mut listeners = entries(&report, "gui.listen");
        let vnc = listeners.next().unwrap();
        assert!(listeners.next().is_none());
        assert_eq!(vnc["subject"], "client");
        assert_eq!(vnc["reason"], "--vnc");
        assert_eq!(
            vnc["target"],
            json!({
                "bind": bind, "auto_port": automatic, "transport": "tcp",
                "protocols": ["rfb"], "authentication": "none", "encryption": "none",
            })
        );
        assert_eq!(entries(&report, "port.listen").count(), 0);
        let outbound = entries(&report, "network.outbound").next().unwrap();
        assert_eq!(outbound["target"]["protocols"], json!([]));
        let text = preview("--show-policy", &args)?;
        assert!(text.contains(&format!("Serve VNC on {bind}/tcp")));
        assert_eq!(entries(&report, "vnc.password.read").count(), 0);
        assert_eq!(text.contains("OS-assigned port"), automatic);
        assert!(text.contains("without authentication or encryption"));
        assert!(text.contains("No audio or clipboard sharing."));
    }
    Ok(())
}

#[test]
fn vnc_password_preview_reports_a_launcher_read_without_opening_the_file() -> anyhow::Result<()> {
    let args = [
        "run",
        "--vnc",
        "0",
        "--vnc-password-file",
        "./missing",
        "app.tar",
    ];
    let report = json_report(&args)?;
    let mut grants = entries(&report, "vnc.password.read");
    let grant = grants.next().unwrap();
    assert!(grants.next().is_none());
    assert_eq!(grant["subject"], "kakuji");
    assert_eq!(grant["lifetime"], "setup");
    assert_eq!(grant["reason"], "--vnc-password-file");
    assert_eq!(grant["target"], json!({"path":"./missing"}));
    let listener = entries(&report, "gui.listen").next().unwrap();
    assert_eq!(listener["subject"], "client");
    assert_eq!(listener["target"]["authentication"], "vnc");
    assert_eq!(listener["target"]["encryption"], "none");
    let text = preview("--show-policy", &args)?;
    assert!(text.contains("./missing"));
    assert!(text.contains("VNC password authentication"));
    assert!(!text.contains("without authentication"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_image_policy_in_text_and_json() -> anyhow::Result<()> {
    let args = [
        "run",
        "--image",
        "--mount",
        "./project=/src",
        "--allow-tcp",
        "*.example.test:443",
        "--control",
        "stdio:",
        "alpine:3",
    ];
    assert_eq!(
        preview("--show-policy", &args)?,
        include_str!("../../src/cli/test/resources/policy/run_image.txt"),
    );
    let expected: Value = serde_json::from_str(include_str!(
        "../../src/cli/test/resources/policy/run_image.json"
    ))?;
    assert_eq!(json_report(&args)?, expected);
    Ok(())
}

#[test]
fn network_provider_contact_is_separate_from_the_guest_egress_policy() -> anyhow::Result<()> {
    let args = [
        "run",
        "--net-from",
        "peer.invalid:1234",
        "--provide-net",
        "0.0.0.0:8080",
        "--provide-net-uplink",
        "wan0",
        "--provide-net-forward-with-nat",
        "missing.tar",
    ];
    let report = json_report(&args)?;
    let connect = entries(&report, "network_link.connect").next().unwrap();
    assert_eq!(connect["subject"], "kakuji");
    assert_eq!(
        connect["target"],
        json!({"transport":"tcp","host":"peer.invalid","port":1234})
    );
    assert_eq!(entries(&report, "network_link.resolve").count(), 1);
    assert_eq!(
        entries(&report, "network_link.listen").next().unwrap()["target"]["bind"],
        "0.0.0.0:8080"
    );
    assert_eq!(entries(&report, "network.resolve").count(), 0);
    assert_eq!(
        entries(&report, "network.outbound").next().unwrap()["target"],
        json!({"default":"deny","protocols":[],"via_provider":true})
    );
    let text = preview("--show-policy", &args)?;
    assert!(text.contains("No direct outbound TCP or UDP via this host"));
    assert!(!text.contains("No guest-selected outbound"));
    Ok(())
}

#[test]
fn network_links_preview_pipe_directions_without_touching_descriptors() -> anyhow::Result<()> {
    let args = [
        "run",
        "--net-from-rwpair",
        "fd:30000",
        "missing pipe",
        "--provide-net",
        "stdio:",
        "missing.tar",
    ];
    let report = json_report(&args)?;
    let pipes = entries(&report, "network_link.pipe").collect::<Vec<_>>();
    assert_eq!(pipes[0]["target"]["fd"], 30000);
    assert_eq!(pipes[0]["target"]["access"], "read");
    assert_eq!(pipes[1]["target"]["path"], "missing pipe");
    assert_eq!(pipes[1]["target"]["access"], "write");
    assert_eq!(entries(&report, "network_link.stdio").count(), 1);
    assert_eq!(
        entries(&report, "stdio").next().unwrap()["target"]["stdout"],
        "host_stderr"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn control_preview_distinguishes_abstract_names_and_paths() -> anyhow::Result<()> {
    for value in ["@vpn", "unix:@vpn"] {
        let run = json_report(&["run", "--control", value, "--idle"])?;
        let listen = &entries(&run, "control.listen").next().unwrap()["target"];
        assert_eq!(listen["abstract"], "vpn");
        assert_eq!(listen["same_user"], true);
        assert!(listen.get("path").is_none() && listen.get("mode").is_none());
        let exec = json_report(&["exec", value, "missing"])?;
        assert_eq!(
            entries(&exec, "control.connect").next().unwrap()["target"]["same_user"],
            true
        );
        assert_eq!(
            entries(&exec, "control.connect").next().unwrap()["target"]["abstract"],
            "vpn"
        );
    }
    for (value, path) in [("./@vpn", "./@vpn"), ("http+unix:@vpn", "@vpn")] {
        let run = json_report(&["run", "--control", value, "--idle"])?;
        let listen = &entries(&run, "control.listen").next().unwrap()["target"];
        assert_eq!(listen["path"], path);
        assert_eq!(listen["mode"], "0600");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn network_pair_never_replaces_or_truncates_a_file() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let input = dir.path().join("input");
    let target = dir.path().join("source.tar");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &input,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;
    fs::write(&target, b"keep")?;
    // A forgotten second argument can put the image path in WRITE_TO.
    let result = Command::new(KAKUJI_BIN)
        .args(["run", "--net-from-rwpair"])
        .arg(&input)
        .arg(&target)
        .arg("missing")
        .output()?;
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("Expected an existing FIFO"),
        "{result:?}"
    );
    assert_eq!(fs::read(target)?, b"keep");
    Ok(())
}
