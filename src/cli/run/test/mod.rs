use crate::cli::shared::resources::parse_memory;
use crate::host::disk::DiskFs;
use clap::{Parser as _, error::ErrorKind};

use super::*;
use crate::cli::{Cli, Command};

fn parse(arguments: &[&str]) -> Result<RunArgs, clap::Error> {
    let cli = Cli::try_parse_from(
        ["kakuji", "run"]
            .into_iter()
            .chain(arguments.iter().copied()),
    )?;
    let Command::Run(args) = cli.command else {
        panic!("Expected run");
    };
    Ok(args)
}

#[test]
fn selection_does_not_promote_command_arguments_to_host_access() -> anyhow::Result<()> {
    let run = parse(&[
        "./missing.tar",
        "--",
        "other-app",
        "--image",
        "--mount-rw",
        "./data=/data",
        "--in-place",
        "--env",
        "TOKEN",
        "--control",
        "stdio:",
        "--vnc",
        "5900",
        "--vnc-password-file",
        "guest-only",
        "--rdp",
        "3389",
        "--display-size",
        "guest-size",
        "--display-density",
        "guest-density",
    ])?
    .build_host_policy_and_input()?;
    assert!(matches!(
        run.host_policy.image,
        RunImageHostPolicy::Local(_)
    ));
    assert!(run.host_policy.shares.entries().is_empty());
    assert!(matches!(
        run.host_policy.storage.disk,
        crate::host::policy::storage::DiskHostPolicy::Temporary { .. }
    ));
    assert!(run.host_policy.environment.inherited().next().is_none());
    assert!(run.host_policy.control.is_none());
    assert!(run.host_policy.gui.is_none());
    assert_eq!(run.input.display, DisplayOptions::default());
    assert_eq!(
        run.input.command.last(),
        Some(&OsString::from("guest-density"))
    );
    assert!(matches!(
        run.host_policy.streams,
        MainStreamHostPolicy::Attached(_)
    ));
    assert_eq!(
        run.input.command.first(),
        Some(&OsString::from("other-app"))
    );
    Ok(())
}

#[test]
fn display_listeners_use_the_same_address_syntax() -> anyhow::Result<()> {
    for value in ["0", "3389", "5900", "192.0.2.7:5901", "[::1]:5900"] {
        let vnc = parse(&["--vnc", value, "app.tar"])?.build_host_policy_and_input()?;
        let http = parse(&["--gui", value, "app.tar"])?.build_host_policy_and_input()?;
        let rdp = parse(&["--rdp", value, "app.tar"])?.build_host_policy_and_input()?;
        let Some(GuiListenerHostPolicy::Vnc {
            address: vnc,
            password_file: None,
        }) = vnc.host_policy.gui
        else {
            panic!("Expected a VNC endpoint");
        };
        let Some(GuiListenerHostPolicy::Http(http)) = http.host_policy.gui else {
            panic!("Expected an HTTP endpoint");
        };
        let Some(GuiListenerHostPolicy::Rdp(rdp)) = rdp.host_policy.gui else {
            panic!("Expected an RDP endpoint");
        };
        assert_eq!(vnc, http);
        assert_eq!(rdp, http);
    }
    for value in [
        "65536",
        "localhost:5900",
        "vnc://127.0.0.1:5900",
        "rdp://127.0.0.1:3389",
    ] {
        for endpoint in ["--gui", "--vnc", "--rdp"] {
            assert!(parse(&[endpoint, value, "app.tar"]).is_err());
        }
    }
    Ok(())
}

#[test]
fn vnc_password_file_requires_vnc_and_only_grants_a_path() -> anyhow::Result<()> {
    for (suffix, expected) in [
        (&["app.tar"][..], ErrorKind::MissingRequiredArgument),
        (&["--gui", "0", "app.tar"], ErrorKind::ArgumentConflict),
        (&["--rdp", "0", "app.tar"], ErrorKind::ArgumentConflict),
    ] {
        let args = [&["--vnc-password-file", "missing"][..], suffix].concat();
        let Err(error) = parse(&args) else {
            panic!("Accepted a VNC password without --vnc");
        };
        assert_eq!(error.kind(), expected);
    }
    let run = parse(&[
        "--vnc-password-file",
        "/dev/fd/63",
        "--vnc",
        "0",
        "app.tar",
        "--",
        "editor",
    ])?
    .build_host_policy_and_input()?;
    let Some(GuiListenerHostPolicy::Vnc {
        password_file: Some(file),
        ..
    }) = run.host_policy.gui
    else {
        panic!("Missing password read grant");
    };
    assert_eq!(file.path(), std::path::Path::new("/dev/fd/63"));
    assert_eq!(run.input.command, [OsString::from("editor")]);
    Ok(())
}

#[test]
fn display_listeners_are_mutually_exclusive() {
    for first in ["--gui", "--vnc", "--rdp"] {
        for second in ["--gui", "--vnc", "--rdp"] {
            let Err(error) = parse(&[first, "0", second, "3389", "app.tar"]) else {
                panic!("Accepted {first} with {second}");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
    }
}

#[test]
fn display_settings_require_a_viewer_and_preserve_the_guest_command() -> anyhow::Result<()> {
    for (option, value) in [("--display-size", "1920x1080"), ("--display-density", "2")] {
        let Err(error) = parse(&[option, value, "app.tar"]) else {
            panic!("Accepted {option} without a display");
        };
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }
    for endpoint in ["--gui", "--vnc", "--rdp"] {
        let run = parse(&[
            "--display-density",
            "1.5",
            endpoint,
            "0",
            "--display-size",
            "1920x1080",
            "app.tar",
            "--",
            "editor",
        ])?
        .build_host_policy_and_input()?;
        assert_eq!(run.input.command, [OsString::from("editor")]);
        assert_eq!(
            run.input.display,
            DisplayOptions::new(
                Some("1920x1080".parse().unwrap()),
                Some("1.5".parse().unwrap())
            )
        );
    }
    Ok(())
}

#[test]
fn reject_explicit_density_below_one_even_if_it_would_round_up() {
    for endpoint in ["--gui", "--vnc", "--rdp"] {
        for density in ["0.5", "0.9999"] {
            let Err(error) = parse(&[endpoint, "0", "--display-density", density, "app.tar"])
            else {
                panic!("Accepted display density {density} for {endpoint}");
            };
            assert_eq!(error.kind(), ErrorKind::ValueValidation);
        }
    }
}

#[test]
fn idle_and_stdio_control_exclude_direct_guest_streams() -> anyhow::Result<()> {
    let idle = parse(&["--control", "1234", "--idle"])?.build_host_policy_and_input()?;
    assert!(matches!(idle.host_policy.image, RunImageHostPolicy::Empty));
    assert!(matches!(
        idle.host_policy.streams,
        MainStreamHostPolicy::Idle
    ));
    let control = parse(&["--control", "stdio:", "app.tar"])?.build_host_policy_and_input()?;
    assert!(matches!(
        control.host_policy.streams,
        MainStreamHostPolicy::ControlStream
    ));
    assert!(
        parse(&["--control", "stdio:", "--tty", "app.tar"])?
            .build_host_policy_and_input()
            .is_err()
    );
    Ok(())
}

#[test]
fn all_destinations_has_two_equivalent_spellings() -> anyhow::Result<()> {
    for args in [
        &["--allow-net-all", "app.tar"][..],
        &["--allow-net", "**", "app.tar"],
    ] {
        let policy = parse(args)?.network_args.host_policy()?;
        assert_eq!(policy.rules().len(), 1);
        assert_eq!(policy.rules()[0].to_string(), "**");
    }
    let Err(error) = parse(&["--allow-net", "*", "app.tar"]) else {
        panic!("A bare * is not a valid destination");
    };
    assert_eq!(error.kind(), ErrorKind::ValueValidation);
    Ok(())
}

#[test]
fn grants_match_the_protocol_and_destination_in_the_same_rule() -> anyhow::Result<()> {
    use crate::network::Destination;
    use Transport::{Tcp, Udp};

    let policy = parse(&[
        "--allow-tcp",
        "**.example.test:443",
        "--allow-udp",
        "*.example.test:53",
        "--allow-udp",
        "192.0.2.0/24:443",
        "--allow-tcp",
        "198.51.100.7",
        "--allow-net",
        "example.test:80",
        "app.tar",
    ])?
    .network_args
    .host_policy()?;
    for (name, port, tcp, udp) in [
        ("example.test", 80, true, true),
        ("api.example.test", 443, true, false),
        ("api.example.test", 53, false, true),
        ("v2.api.example.test", 443, true, false),
        ("v2.api.example.test", 53, false, false),
    ] {
        let peer = Destination::Name(name, port);
        assert!(policy.allows_lookup(name));
        assert_eq!(policy.allows(Tcp, peer), tcp, "{peer:?}");
        assert_eq!(policy.allows(Udp, peer), udp, "{peer:?}");
    }
    for (address, tcp, udp) in [
        ("192.0.2.10:443", false, true),
        ("192.0.2.10:53", false, false),
        ("192.0.3.10:443", false, false),
        ("198.51.100.7:53", true, false),
    ] {
        let peer = Destination::Ip(address.parse()?);
        assert_eq!(policy.allows(Tcp, peer), tcp, "{peer:?}");
        assert_eq!(policy.allows(Udp, peer), udp, "{peer:?}");
    }
    Ok(())
}

#[test]
fn protocol_specific_wildcards_grant_only_one_transport() -> anyhow::Result<()> {
    use crate::network::Destination;
    for (option, grant, reject) in [
        ("--allow-tcp", Transport::Tcp, Transport::Udp),
        ("--allow-udp", Transport::Udp, Transport::Tcp),
    ] {
        let policy = parse(&[option, "**", "app.tar"])?
            .network_args
            .host_policy()?;
        for peer in [
            Destination::Name("example.test", 443),
            Destination::Ip("192.0.2.10:53".parse()?),
        ] {
            assert!(policy.allows(grant, peer));
            assert!(!policy.allows(reject, peer));
        }
        assert!(parse(&[option, "*", "app.tar"]).is_err());
        assert!(parse(&[option, "example.com:443/udp", "app.tar"]).is_err());
        assert!(Cli::try_parse_from(["kakuji", "cont", "run", option, "**", "ubuntu"]).is_err());
    }
    for unknown in ["--allow-tcp-all", "--allow-udp-all"] {
        assert!(parse(&[unknown, "app.tar"]).is_err());
    }
    Ok(())
}

#[test]
fn disk_size_is_independent_of_memory() -> anyhow::Result<()> {
    assert_eq!(parse(&["app.tar"])?.guest_disk_bytes, None);
    assert_eq!(parse(&["app.tar"])?.writable_layer_fs, None);
    assert_eq!(
        parse(&["--disk-fs", "btrfs", "app.tar"])?.writable_layer_fs,
        Some(UpperFs::Disk(DiskFs::Btrfs))
    );
    assert_eq!(
        parse(&["--disk-fs", "tmpfs", "app.tar"])?.writable_layer_fs,
        Some(UpperFs::Tmpfs)
    );
    assert!(parse(&["--disk-fs", "unknown", "app.tar"]).is_err());
    for (flag, value) in [
        ("--disk", "8G"),
        ("--disk-fs", "ext4"),
        ("--disk-file", "work.img"),
    ] {
        assert!(Cli::try_parse_from(["kakuji", "cont", "run", flag, value, "image"]).is_err());
    }
    let args = parse(&["--disk", "64G", "--memory", "1g", "app.tar"])?;
    assert_eq!(args.guest_disk_bytes, Some(crate::host::disk::DEFAULT_DISK));
    assert_eq!(args.cpu_args.guest_memory_bytes, Some(1 << 30));
    for (size, bytes) in [
        ("64M", 64 << 20),
        ("65540k", 65540 << 10),
        ("67112960", 67112960),
        ("1t", 1u64 << 40),
    ] {
        assert_eq!(parse_disk(size), Ok(bytes));
    }
    for size in ["0", "63M", "67108865", "1025G", "18446744073709551615T"] {
        assert!(parse_disk(size).is_err(), "{size}");
    }
    Ok(())
}

#[test]
fn in_place_needs_an_explicit_local_source_and_no_other_disk() -> anyhow::Result<()> {
    assert!(parse(&["--in-place", "rootfs"])?.write_image_in_place);
    assert!(!parse(&["rootfs"])?.write_image_in_place);
    let idle = ["--control", "stdio:", "--idle", "--in-place"];
    assert!(parse(&idle).is_err());
    assert!(parse(&[idle.as_slice(), &["rootfs"]].concat())?.write_image_in_place);
    for other in [
        &["--image"][..],
        &["--disk", "1G"],
        &["--disk-fs", "ext4"],
        &["--disk-fs", "tmpfs"],
        &["--disk-file", "delta"],
    ] {
        assert!(parse(&[&["--in-place"], other, &["rootfs"]].concat()).is_err());
    }
    assert!(Cli::try_parse_from(["kakuji", "cont", "run", "--in-place", "image"]).is_err());
    Ok(())
}

#[test]
fn disk_file_preserves_explicit_options() -> anyhow::Result<()> {
    let args = parse(&["--disk-file", "work.img", "--image", "alpine:3"])?;
    assert_eq!(
        args.disk_file_path.as_deref(),
        Some(std::path::Path::new("work.img"))
    );
    assert_eq!(
        (args.guest_disk_bytes, args.writable_layer_fs),
        (None, None)
    );
    let args = parse(&[
        "--disk-file",
        "work.img",
        "--disk",
        "64G",
        "--disk-fs",
        "ext4",
        "--control",
        "stdio:",
        "--idle",
    ])?;
    assert_eq!(args.image_source, None);
    assert_eq!(
        (args.guest_disk_bytes, args.writable_layer_fs),
        (Some(64 << 30), Some(UpperFs::Disk(DiskFs::Ext4)))
    );
    Ok(())
}

#[test]
fn memory_is_checked_before_starting_the_worker() {
    for (size, bytes) in [
        ("64M", 64 << 20),
        ("64g", 64u64 << 30),
        ("65540K", 65540 << 10),
    ] {
        assert_eq!(parse_memory(size), Ok(bytes));
    }
    for size in [
        "0",
        "65532K",
        "67108865",
        "68719480832",
        "18446744073709551615G",
    ] {
        assert!(parse_memory(size).is_err(), "{size}");
    }
}

#[test]
fn run_defaults_to_one_host_cpu_and_automatic_memory() -> anyhow::Result<()> {
    for argv in [vec!["app.tar"], vec!["--image", "ubuntu"]] {
        let args = parse(&argv)?;
        assert_eq!(args.cpu_args.max_host_cpu_count.get(), 1);
        assert_eq!(args.cpu_args.guest_memory_bytes, None);
        assert_eq!(args.cpu_args.mode(false), default_cpu_mode());
        assert!(!args.cpu_args.use_minimal_devices);
    }
    for flag in ["--experimental-rust-cpu", "--cpu"] {
        let Err(error) = parse(&[flag, "app.tar"]) else {
            panic!("Unexpectedly accepted {flag}");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    Ok(())
}

#[test]
fn kvm_options_apply_to_the_selected_level_only() -> anyhow::Result<()> {
    let accelerated = parse(&["--host-kvm", "app.tar"])?;
    assert!(accelerated.cpu_args.use_host_kvm);
    assert!(!accelerated.cpu_args.provide_guest_kvm);
    let outer = parse(&[
        "--kvm",
        "outer.tar",
        "--",
        "kakuji",
        "run",
        "--host-kvm",
        "inner.tar",
    ])?;
    assert!(!outer.cpu_args.use_host_kvm);
    assert!(outer.cpu_args.provide_guest_kvm);
    assert_eq!(
        outer.guest_argv,
        ["kakuji", "run", "--host-kvm", "inner.tar"]
    );
    assert!(parse(&["--no-host-kvm", "app.tar"]).is_err());
    assert!(parse(&["--host-kvm", "--kvm", "app.tar"]).is_err());
    assert!(parse(&["--profile", "p.jsonl", "--host-kvm", "app.tar"]).is_err());
    for flag in [
        "--host-kvm",
        "--kvm",
        "--host-hvf",
        "--no-host-hvf",
        "--minimal-devices",
    ] {
        let Err(error) = Cli::try_parse_from(["kakuji", "cont", "run", flag, "ubuntu"]) else {
            panic!("Unexpected {flag} on container run");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    Ok(())
}

fn default_cpu_mode() -> process::CpuMode {
    if cfg!(host_hvf) {
        process::CpuMode::HostHvf(HvfHostPolicy::IfAvailable)
    } else {
        process::CpuMode::Software
    }
}

#[test]
fn minimal_devices_is_independent_of_cpu_mode() -> anyhow::Result<()> {
    use crate::host::process::CpuMode;
    for (flags, mode) in [
        (&[][..], default_cpu_mode()),
        (&["--no-host-hvf"], CpuMode::Software),
        (&["--kvm"], CpuMode::GuestKvm),
        (&["--host-kvm"], CpuMode::HostKvm),
        (&["--host-hvf"], CpuMode::HostHvf(HvfHostPolicy::Required)),
    ] {
        let guest = parse(&[&["--minimal-devices"][..], flags, &["app.tar"]].concat())?;
        assert_eq!(guest.cpu_args.mode(false), mode);
        assert!(guest.cpu_args.use_minimal_devices);
        let worker = Cli::try_parse_from(
            [
                &["kakuji", process::RUN_WORKER_COMMAND][..],
                flags,
                &["--minimal-devices"],
            ]
            .concat(),
        )?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = worker.command else {
            panic!("Expected run worker");
        };
        assert_eq!(args.cpu_args.mode(false), mode);
        assert!(args.cpu_args.use_minimal_devices);
    }
    Ok(())
}

#[test]
fn host_hvf_selects_one_backend_in_both_launcher_and_worker() -> anyhow::Result<()> {
    let guest = parse(&["--host-hvf", "app.tar", "--", "echo", "--kvm"])?;
    assert_eq!(
        guest.cpu_args.mode(false),
        process::CpuMode::HostHvf(HvfHostPolicy::Required)
    );
    assert_eq!(guest.guest_argv, ["echo", "--kvm"]);
    assert_eq!(
        parse(&["app.tar", "echo", "--host-hvf"])?
            .cpu_args
            .mode(false),
        default_cpu_mode()
    );
    let worker = Cli::try_parse_from(["kakuji", process::RUN_WORKER_COMMAND, "--host-hvf"])?;
    let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = worker.command else {
        panic!("Expected run worker");
    };
    assert_eq!(args.cpu_args.mode(false), guest.cpu_args.mode(false));
    for conflict in [
        &["--kvm"][..],
        &["--host-kvm"],
        &["--profile", "p.jsonl"],
        &["--no-host-hvf"],
    ] {
        let Err(error) = parse(&[&["--host-hvf"], conflict, &["app.tar"]].concat()) else {
            panic!("Unexpected --host-hvf with {conflict:?}");
        };
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }
    Ok(())
}

#[test]
fn implicit_hvf_preserves_software_only_features_and_other_cpu_choices() -> anyhow::Result<()> {
    use process::CpuMode;
    for (flags, expected) in [
        (&["--memory", "64M"][..], default_cpu_mode()),
        (&["--memory", "65540K"], CpuMode::Software),
        (&["--no-host-hvf"], CpuMode::Software),
        (&["--profile", "p.jsonl"], CpuMode::Software),
        (
            &["--no-host-hvf", "--profile", "p.jsonl"],
            CpuMode::Software,
        ),
        (&["--no-host-hvf", "--kvm"], CpuMode::GuestKvm),
        (&["--no-host-hvf", "--host-kvm"], CpuMode::HostKvm),
        (&["--event-log", "e.jsonl"], default_cpu_mode()),
        (&["--control", "stdio:"], default_cpu_mode()),
    ] {
        let args = parse(&[flags, &["app.tar"]].concat())?;
        assert_eq!(
            args.cpu_args.mode(args.profile_path.is_some()),
            expected,
            "{flags:?}"
        );
    }
    for spelling in ["--auto-host-hvf", "--host-hvf=auto", "--host-hvf=off"] {
        assert!(parse(&[spelling, "app.tar"]).is_err());
    }
    Ok(())
}

#[test]
fn worker_profile_flag_conflicts_with_host_acceleration() -> anyhow::Result<()> {
    let worker = process::RUN_WORKER_COMMAND;
    let cli = Cli::try_parse_from(["kakuji", worker, "--profile"])?;
    let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
        panic!("Expected run worker");
    };
    assert!(args.profiling_enabled);
    assert_eq!(
        args.cpu_args.mode(args.profiling_enabled),
        process::CpuMode::Software
    );
    for backend in ["--host-kvm", "--host-hvf"] {
        let Err(error) = Cli::try_parse_from(["kakuji", worker, backend, "--profile"]) else {
            panic!("Accepted --profile with {backend}");
        };
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }
    Ok(())
}

#[test]
fn retired_process_limit_is_only_a_guest_argument() -> anyhow::Result<()> {
    for command in ["run", process::RUN_WORKER_COMMAND] {
        let Err(error) =
            Cli::try_parse_from(["kakuji", command, "--process-limit", "4", "app.tar"])
        else {
            panic!("Unexpected --process-limit on {command}");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    let args = parse(&["app.tar", "echo", "--process-limit", "4"])?;
    assert_eq!(args.guest_argv, ["echo", "--process-limit", "4"]);
    let args = parse(&["--image", "ubuntu", "--", "--process-limit", "4"])?;
    assert_eq!(args.guest_argv, ["--process-limit", "4"]);
    Ok(())
}

#[test]
fn host_cpus_is_a_positive_run_option() -> anyhow::Result<()> {
    let cap = parse(&["--host-cpus=100", "app.tar"])?;
    assert_eq!(cap.cpu_args.max_host_cpu_count.get(), 100);
    let args = parse(&["--host-cpus", "4", "--memory", "1G", "app.tar"])?;
    assert_eq!(args.cpu_args.max_host_cpu_count.get(), 4);
    assert_eq!(args.cpu_args.guest_memory_bytes, Some(1 << 30));
    let args = parse(&[
        "--image",
        "--host-cpus=2",
        "ubuntu",
        "echo",
        "--host-cpus",
        "8",
    ])?;
    assert_eq!(args.cpu_args.max_host_cpu_count.get(), 2);
    assert_eq!(args.guest_argv, ["echo", "--host-cpus", "8"]);
    for value in ["0", "-1", "1.5", "all", "18446744073709551616"] {
        assert!(parse(&["--host-cpus", value, "app.tar"]).is_err());
    }
    assert!(parse(&["app.tar", "--host-cpus"]).is_err());
    for name in ["container", "cont"] {
        let Err(error) = Cli::try_parse_from(["kakuji", name, "run", "--host-cpus", "2", "ubuntu"])
        else {
            panic!("Unexpected --host-cpus on {name} run");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    Ok(())
}

#[test]
fn host_routes_are_not_worker_arguments() -> anyhow::Result<()> {
    for flag in [
        "--allow-net",
        "--allow-tcp",
        "--allow-udp",
        "--allow-net-all",
        "--port",
        "--mount",
        "--mount-rw",
        "--disk-file",
        "--in-place",
    ] {
        let Err(error) = Cli::try_parse_from(["kakuji", process::RUN_WORKER_COMMAND, flag]) else {
            panic!("unexpected launcher argument {flag} on worker");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    let cli = Cli::try_parse_from([
        "kakuji",
        process::RUN_WORKER_COMMAND,
        "--",
        "echo",
        "--allow-net-all",
    ])?;
    let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
        panic!("expected a run worker");
    };
    assert_eq!(args.guest_argv, ["echo", "--allow-net-all"]);
    Ok(())
}

#[test]
fn worker_parses_host_cpus_before_the_guest_command() -> anyhow::Result<()> {
    let cli = Cli::try_parse_from([
        "kakuji",
        process::RUN_WORKER_COMMAND,
        "--memory",
        "1073741824",
        "--host-cpus",
        "3",
        "--",
        "echo",
        "--host-cpus=1",
    ])?;
    let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
        panic!("Expected a run worker");
    };
    assert_eq!(args.cpu_args.max_host_cpu_count.get(), 3);
    assert_eq!(args.guest_argv, ["echo", "--host-cpus=1"]);
    Ok(())
}

#[test]
fn retired_kwemu_option_is_only_a_guest_argument() -> anyhow::Result<()> {
    let choice = parse(&["--use-kwemu", "app.tar"]);
    assert_eq!(
        choice.err().map(|e| e.kind()),
        Some(ErrorKind::UnknownArgument)
    );
    for command in ["container", "cont"] {
        let Err(error) = Cli::try_parse_from(["kakuji", command, "run", "--use-kwemu", "ubuntu"])
        else {
            panic!("Unexpected kwemu option on {command} run");
        };
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
    let args = parse(&["app.tar", "echo", "--use-kwemu"])?;
    assert_eq!(args.guest_argv, ["echo", "--use-kwemu"]);
    Ok(())
}

#[test]
fn idle_needs_control_but_no_main_command_or_image() -> anyhow::Result<()> {
    let args = parse(&["--control", "stdio:", "--idle"])?;
    assert!(args.start_idle && args.image_source.is_none() && args.guest_argv.is_empty());
    let args = parse(&["--control", "1234", "--idle", "--image", "alpine"])?;
    assert_eq!(args.image_source, Some("alpine".into()));
    for args in [
        &["--idle"][..],
        &["--control", "stdio:"],
        &["--control", "stdio:", "--idle", "--image"],
        &["--control", "stdio:", "--idle", "app.tar", "--", "sh"],
        &["--control", "1234", "--idle", "--tty"],
    ] {
        assert!(parse(args).is_err(), "{args:?}");
    }
    Ok(())
}

#[test]
fn image_is_an_explicit_source_mode() -> anyhow::Result<()> {
    let registry_image = "mcr.microsoft.com/devcontainers/base:trixie";
    for name in [
        "ubuntu",
        "ubuntu:latest",
        "./ubuntu:latest",
        "images/app",
        registry_image,
    ] {
        let args = parse(&[name, "--tty"])?;
        assert!(!args.use_named_image);
        assert_eq!(args.image_source, Some(name.into()));
        assert!(args.force_tty);
    }
    let args = parse(&["--image", registry_image, "bash", "-l"])?;
    assert!(args.use_named_image);
    assert_eq!(args.image_source, Some(registry_image.into()));
    assert_eq!(args.guest_argv, ["bash", "-l"]);
    let args = parse(&["--image", "--memory", "4G", "ubuntu", "ls", "-la"])?;
    assert!(args.use_named_image);
    assert_eq!(args.image_source, Some("ubuntu".into()));
    assert_eq!(args.pull_policy, PullPolicy::Missing);
    assert_eq!(args.cpu_args.guest_memory_bytes, Some(4 << 30));
    assert_eq!(args.guest_argv, ["ls", "-la"]);
    Ok(())
}

#[test]
fn named_images_preserve_guest_arguments() -> anyhow::Result<()> {
    let args = parse(&["--pull", "never", "--image", "ubuntu", "--", "ls", "-la"])?;
    assert_eq!(args.pull_policy, PullPolicy::Never);
    assert_eq!(args.guest_argv, ["ls", "-la"]);
    let args = parse(&[
        "--image",
        "--pull=always",
        "ubuntu",
        "echo",
        "--image",
        "--pull",
        "never",
    ])?;
    assert_eq!(args.pull_policy, PullPolicy::Always);
    assert_eq!(args.guest_argv, ["echo", "--image", "--pull", "never"]);
    let args = parse(&["app.tar", "--", "--image", "--pull=always"])?;
    assert!(!args.use_named_image);
    assert_eq!(args.guest_argv, ["--image", "--pull=always"]);
    Ok(())
}

#[test]
fn pull_requires_image_mode_and_a_valid_policy() {
    for (argv, expected) in [
        (
            vec!["--pull=always", "app.tar"],
            ErrorKind::MissingRequiredArgument,
        ),
        (
            vec!["--image", "--pull=maybe", "ubuntu"],
            ErrorKind::InvalidValue,
        ),
        (vec!["--image"], ErrorKind::MissingRequiredArgument),
    ] {
        let Err(error) = parse(&argv) else {
            panic!("Unexpected success for {argv:?}")
        };
        assert_eq!(error.kind(), expected);
    }
}

#[test]
fn supplied_network_rejects_all_direct_guest_network_grants() {
    for supply in [
        &["--net-from", "./provider"][..],
        &["--net-from-rwpair", "fd:3", "fd:4"],
    ] {
        for grant in [
            &["--allow-net", "example.net"][..],
            &["--allow-tcp", "**"],
            &["--allow-udp", "localhost:53"],
            &["--allow-net-all"],
            &["--port", "0=8080"],
            &["--port", "guest:123=host:127.0.0.1:123/udp"],
        ] {
            for args in [
                [supply, grant, &["app.tar"]].concat(),
                [grant, supply, &["app.tar"]].concat(),
            ] {
                let Err(error) = parse(&args) else {
                    panic!("Unexpected direct grant: {args:?}")
                };
                assert_eq!(
                    error.kind(),
                    ErrorKind::ArgumentConflict,
                    "{args:?} {error}"
                );
            }
        }
    }
}

#[test]
fn provider_settings_belong_only_to_providers_and_do_not_authorize_host_access()
-> anyhow::Result<()> {
    for provider in [
        &["--provide-net", "./vpn.sock"][..],
        &["--provide-net-rwpair", "fd:3", "fd:4"],
    ] {
        let run = parse(&[provider, &["app.tar"]].concat())?.build_host_policy_and_input()?;
        assert!(!run.host_policy.network.enabled());
        assert!(!run.input.links.forward_with_nat);
        assert_eq!(run.input.links.uplink, None);
        let relay = parse(
            &[
                provider,
                &[
                    "--net-from",
                    "127.0.0.1:8080",
                    "--provide-net-uplink",
                    "wan0",
                    "--provide-net-forward-with-nat",
                    "app.tar",
                ],
            ]
            .concat(),
        )?
        .build_host_policy_and_input()?;
        let links = relay.host_policy.links.unwrap();
        assert!(links.upstream().is_some() && links.downstream().is_some());
        assert!(!relay.host_policy.network.enabled());
        assert!(relay.input.links.forward_with_nat);
        assert_eq!(relay.input.links.uplink.as_deref(), Some("wan0"));
        assert!(
            parse(&[provider, &["--allow-udp", "vpn.example:51820", "app.tar"]].concat())?
                .build_host_policy_and_input()?
                .host_policy
                .network
                .egress_enabled()
        );
        assert!(
            parse(&[provider, &["--provide-net-forward-with-nat", "app.tar"]].concat()).is_err()
        );
    }
    assert!(parse(&["--provide-net-uplink", "wg0", "app.tar"]).is_err());
    for iface in [
        "",
        "lo",
        ".",
        "..",
        "lan0",
        "lan8",
        "a/b",
        "wan0:1",
        "a b",
        "0123456789abcdef",
    ] {
        assert!(
            parse(&[
                "--provide-net",
                "./vpn",
                "--provide-net-uplink",
                iface,
                "app.tar"
            ])
            .is_err(),
            "{iface:?}"
        );
    }
    Ok(())
}

#[test]
fn link_pair_taken_in_order_and_guest_options_are_not_host_grants() -> anyhow::Result<()> {
    use crate::host::policy::links::{LinkHostPolicy, PipeHostPolicy};
    let run = parse(&[
        "--net-from-rwpair",
        "in pipe",
        "out,pipe",
        "./app.tar",
        "--",
        "run",
        "--allow-net-all",
        "--provide-net",
        "foo",
    ])?
    .build_host_policy_and_input()?;
    assert!(!run.host_policy.network.enabled());
    let links = run.host_policy.links.unwrap();
    assert!(links.downstream().is_none());
    let Some(LinkHostPolicy::RwPair {
        read: PipeHostPolicy::Path(read),
        write: PipeHostPolicy::Path(write),
    }) = links.upstream()
    else {
        panic!("expected a pair of FIFOs")
    };
    assert_eq!(read, std::path::Path::new("in pipe"));
    assert_eq!(write, std::path::Path::new("out,pipe"));
    assert_eq!(
        run.input.command,
        ["run", "--allow-net-all", "--provide-net", "foo"]
    );
    for (single, pair) in [
        ("--provide-net", "--provide-net-rwpair"),
        ("--net-from", "--net-from-rwpair"),
    ] {
        assert!(parse(&[single, "a", single, "b", "app.tar"]).is_err());
        assert!(parse(&[single, "a", pair, "fd:3", "fd:4", "app.tar"]).is_err());
        assert!(parse(&[pair, "fd:3", "fd:4", pair, "p1", "p2", "app.tar"]).is_err());
    }
    Ok(())
}

#[test]
fn link_stdio_owns_both_streams() -> anyhow::Result<()> {
    for conflicts in [
        &["--control", "stdio:"][..],
        &["--tty"],
        &["--provide-net", "stdio:"],
    ] {
        assert!(
            parse(&[&["--net-from", "stdio:"][..], conflicts, &["app.tar"]].concat())?
                .build_host_policy_and_input()
                .is_err()
        );
    }
    let run = parse(&["--provide-net", "stdio:", "--control", "./ctl", "app.tar"])?
        .build_host_policy_and_input()?;
    assert!(matches!(
        run.host_policy.streams,
        MainStreamHostPolicy::NetworkStream
    ));
    Ok(())
}

#[test]
fn inherited_descriptors_are_exclusive_even_in_a_preview() -> anyhow::Result<()> {
    for args in [
        &["--net-from-rwpair", "fd:3", "fd:3", "app.tar"][..],
        &[
            "--net-from",
            "fd:4",
            "--provide-net-rwpair",
            "fd:3",
            "fd:4",
            "app.tar",
        ],
    ] {
        assert!(parse(args)?.build_host_policy_and_input().is_err());
    }
    Ok(())
}

#[test]
fn named_network_pipes_are_distinct_before_opening_them() -> anyhow::Result<()> {
    for endpoints in [
        &["--net-from-rwpair", "missing", "missing"][..],
        &["--provide-net-rwpair", "missing", "./missing"],
        &[
            "--net-from-rwpair",
            "missing",
            "out",
            "--provide-net-rwpair",
            "fd:4",
            "missing",
        ],
    ] {
        let args = [endpoints, &["app.tar"]].concat();
        assert!(
            parse(&args)?.build_host_policy_and_input().is_err(),
            "{args:?}"
        );
    }
    parse(&[
        "--net-from-rwpair",
        "in",
        "./out",
        "--provide-net-rwpair",
        "/in",
        "fd:4",
        "app.tar",
    ])?
    .build_host_policy_and_input()?;
    Ok(())
}
