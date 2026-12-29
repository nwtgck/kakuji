use super::dockerfile::{self, Command, Instruction, Sources, Vars};
use super::{BuildImage, Layer, ignore::Ignore};
use crate::guest::layer as wire;
use std::io::Write;
use std::path::Path;

#[test]
fn build_context_only_opens_stdin_when_selected() -> anyhow::Result<()> {
    use crate::host::policy::images::{BuildContextReadHostPolicy, DockerfileReadHostPolicy};
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("Dockerfile"), "FROM file")?;
    let directory = |dockerfile| BuildContextReadHostPolicy::Directory {
        root: dir.path().to_owned(),
        dockerfile,
    };
    let (source, context) = super::context::read(
        directory(DockerfileReadHostPolicy::InContext),
        || -> std::io::Empty { panic!("file input must not acquire stdin") },
    )?;
    assert_eq!(source, "FROM file");
    assert!(context.is_some());
    for (host_policy, has_context) in [
        (directory(DockerfileReadHostPolicy::Stdin), true),
        (BuildContextReadHostPolicy::Stdin, false),
    ] {
        let (source, context) = super::context::read(host_policy, || "FROM stdin".as_bytes())?;
        assert_eq!(source, "FROM stdin");
        assert_eq!(context.is_some(), has_context);
    }
    Ok(())
}

#[test]
fn logical_lines_keep_physical_locations_and_quoting() -> anyhow::Result<()> {
    let input = "\u{feff}# syntax=docker/dockerfile:1\r\nFROM scratch\r\nEnv A=\"\\$B one\" \\\r\n # hello\r\n   B='$B' C=${B}\r\nRUN [ -e /a ] && echo '# ok'\nCMD [\"echo\",\"$B\"]";
    let steps = dockerfile::parse(input)?;
    assert_eq!(
        steps.iter().map(|s| s.line).collect::<Vec<_>>(),
        [2, 3, 6, 7]
    );
    let Instruction::Env(words) = &steps[1].instruction else {
        panic!()
    };
    let vars = Vars::from([("B".to_owned(), "quoted".to_owned())]);
    let values = words
        .iter()
        .map(|w| w.expand(&vars))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(values, ["A=$B one", "B=$B", "C=quoted"]);
    assert!(
        matches!(&steps[2].instruction, Instruction::Run(Command::Shell(s)) if s == "[ -e /a ] && echo '# ok'")
    );
    assert!(
        matches!(&steps[3].instruction, Instruction::Cmd(Command::Exec(argv)) if argv == &["echo","$B"])
    );
    Ok(())
}

#[test]
fn heredocs_keep_comments_whitespace_and_literal_variables() -> anyhow::Result<()> {
    let source = r#"FROM scratch
COPY <<-'end' /literal
	# not a comment
	$WORD
	end
COPY <<end /expanded
${WORD}!
end
RUN cat <<'MESSAGE' > /msg
Hello
MESSAGE
RUN echo '<<EOF'
"#;
    let vars = Vars::from([("WORD".to_owned(), "hello".to_owned())]);
    let steps = dockerfile::parse(source)?;
    for (step, expected) in steps[1..3]
        .iter()
        .zip(["# not a comment\n$WORD\n", "hello!\n"])
    {
        let Instruction::Copy {
            sources: Sources::Here { contents, .. },
            ..
        } = &step.instruction
        else {
            panic!()
        };
        assert_eq!(contents.expand(&vars)?, expected);
    }
    assert!(
        matches!(&steps[3].instruction, Instruction::Run(Command::Shell(s)) if s == "cat <<'MESSAGE' > /msg\nHello\nMESSAGE\n")
    );
    assert!(
        matches!(&steps[4].instruction, Instruction::Run(Command::Shell(s)) if s == "echo '<<EOF'")
    );
    Ok(())
}

#[test]
fn unsupported_or_invalid_steps_report_their_start() {
    for step in [
        "ADD . /",
        "COPY --from=x src dst",
        "RUN --mount=type=secret true",
        "RUN <<END\noops",
        "SHELL []",
        "ENV x",
        "USER 'alice",
        "CMD [1]",
        "FROM extra",
    ] {
        let source = format!("FROM scratch\nRUN false\n{step}");
        let Err(error) = dockerfile::parse(&source) else {
            panic!("Accepted {step}")
        };
        assert!(error.to_string().starts_with("Dockerfile:3:"), "{error}");
    }
}

#[test]
fn ignore_uses_last_match_and_directory_boundaries() -> anyhow::Result<()> {
    let rules = Ignore::parse(
        "#comment\n/.git/\nsecret\n!secret/public/**\n**/*.key\n!one.key\na/**/c\nb?.txt\n",
    )?;
    for excluded in [
        ".git/index",
        "secret/x",
        "secret/public/x.key",
        "a/c",
        "a/b/c/d",
        "b1.txt",
        "bあ.txt",
        "dir/.key",
    ] {
        assert!(!rules.include(Path::new(excluded)), "{excluded}");
    }
    for included in [
        "sub/.git/index",
        ".gitignore",
        "secret/public/a",
        "one.key",
        "a/b/cd",
        "b10.txt",
    ] {
        assert!(rules.include(Path::new(included)), "{included}");
    }
    assert!(Ignore::parse("!").is_err());
    Ok(())
}

#[test]
fn run_layer_rejects_truncation_and_ambiguous_paths() -> anyhow::Result<()> {
    for name in ["/tmp/name", "../name", "a/../../name", "a/.wh.target", ""] {
        let mut image = BuildImage::scratch();
        let mut layer = Layer::new(&mut image)?;
        assert!(
            layer
                .append(
                    Path::new(name),
                    wire::FILE,
                    super::layer::header(0o644, 0),
                    std::io::empty()
                )
                .is_err()
        );
    }
    for data in [vec![], vec![wire::FILE, 1], vec![wire::END, wire::END]] {
        let mut image = BuildImage::scratch();
        let mut layer = Layer::new(&mut image)?;
        let mut input = tempfile::tempfile()?;
        input.write_all(&data)?;
        assert!(layer.changes(input).is_err());
    }
    Ok(())
}

#[test]
fn shell_shifts_and_comments_are_not_heredocs() -> anyhow::Result<()> {
    for script in [
        "echo $((1 << 10))",
        "echo $((1<<10))",
        "echo $(((1 + 2) << 3))",
        "echo ok # use << here",
    ] {
        let steps = dockerfile::parse(&format!("FROM scratch\nRUN {script}\nCMD ok"))?;
        assert!(
            matches!(&steps[1].instruction, Instruction::Run(Command::Shell(s)) if s == script)
        );
        assert_eq!(steps[2].line, 3);
    }
    let steps = dockerfile::parse("FROM scratch\nRUN echo $((1<<2)); cat <<END\ntext\nEND")?;
    assert!(
        matches!(&steps[1].instruction, Instruction::Run(Command::Shell(s)) if s.ends_with("\ntext\nEND\n"))
    );
    Ok(())
}

#[test]
fn run_layer_preserves_root_metadata_and_fractional_mtime() -> anyhow::Result<()> {
    let mut image = BuildImage::scratch();
    let mut layer = Layer::new(&mut image)?;
    let mut stream = tempfile::tempfile()?;
    stream.write_all(&[wire::DIR])?;
    for value in [1u32, 0o770, 123, 456] {
        stream.write_all(&value.to_le_bytes())?;
    }
    stream.write_all(&1234u64.to_le_bytes())?;
    stream.write_all(&0u64.to_le_bytes())?;
    stream.write_all(&123456u32.to_le_bytes())?;
    stream.write_all(&[b'.', wire::END])?;
    layer.changes(stream)?;
    let mut archive = layer.finish()?.unwrap();
    std::io::Seek::rewind(&mut archive)?;
    let mut archive = tar::Archive::new(archive);
    let mut entries = archive.entries()?;
    let mut root = entries.next().unwrap()?;
    assert_eq!(root.path()?.as_ref(), Path::new("."));
    assert!(root.header().entry_type().is_dir());
    assert_eq!(root.header().mode()?, 0o770);
    assert_eq!(root.header().uid()?, 123);
    assert_eq!(root.header().gid()?, 456);
    let time = root.pax_extensions()?.unwrap().next().unwrap()?;
    assert_eq!(time.key_bytes(), b"mtime");
    assert_eq!(time.value_bytes(), b"1234.000123456");
    assert!(entries.next().is_none());
    Ok(())
}
