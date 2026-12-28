//! Keep software CPU execution independent of host resource acquisition.
//! These checks cover direct imports and paths, including inactive cfgs.
//! They do not resolve types, expand macros or follow calls through the
//! handwritten CPU, device dispatch, hardware backends or build tools.
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Member, UseTree};

#[derive(Clone, Copy, PartialEq)]
enum TranslationSource {
    Cpu,
    Kernel,
    Observation,
}

struct TranslationCheck {
    source: TranslationSource,
    error: Option<syn::Error>,
}

impl TranslationCheck {
    fn reject(&mut self, node: &impl Spanned, reason: &str) {
        self.error
            .get_or_insert_with(|| syn::Error::new(node.span(), reason));
    }

    // Local types and instruction variants use UpperCamelCase. The module
    // roots below are the dependencies of the software instruction engine.
    fn root(&mut self, name: &syn::Ident) {
        let ident = name.to_string();
        let root = ident.as_str();
        let local = match self.source {
            TranslationSource::Cpu => {
                matches!(root, "core" | "super" | "self" | "test")
                    || matches!(
                        root,
                        "decode" | "translated" | "vgic" | "comparison" | "lower"
                    )
                    || matches!(root, "estimate" | "precision" | "rounding")
                    || matches!(root, "sha1" | "sha256" | "sha512")
            }
            TranslationSource::Kernel | TranslationSource::Observation => false,
        };
        if local
            || root.starts_with(char::is_uppercase)
            || matches!(root, "batch" | "compact" | "f32" | "f64")
            || matches!(root, "i8" | "i16" | "i32" | "i64" | "i128" | "isize")
            || matches!(root, "u8" | "u16" | "u32" | "u64" | "u128" | "usize")
        {
            return;
        }
        self.reject(name, &format!("unexpected CPU dependency {name}"));
    }

    fn import(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Path(p) => self.root(&p.ident),
            UseTree::Name(n) => self.root(&n.ident),
            UseTree::Rename(r) => self.root(&r.ident),
            UseTree::Group(g) => g.items.iter().for_each(|item| self.import(item)),
            UseTree::Glob(_) => self.reject(tree, "unqualified import"),
        }
    }
}

impl<'ast> Visit<'ast> for TranslationCheck {
    fn visit_item(&mut self, item: &'ast Item) {
        match (self.source, item) {
            (TranslationSource::Cpu, Item::ExternCrate(_)) => {
                self.reject(item, "external CPU dependency")
            }
            (TranslationSource::Cpu, Item::Use(import)) => self.import(&import.tree),
            (TranslationSource::Cpu, _)
            | (_, Item::Const(_))
            | (TranslationSource::Kernel, Item::Fn(_) | Item::Static(_)) => (),
            _ => self.reject(item, "unexpected item in generated code"),
        }
        visit::visit_item(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.leading_colon.is_some() && self.source != TranslationSource::Cpu {
            self.reject(path, "absolute path in generated code");
        } else if path.segments.len() > 1 {
            let name = &path.segments[0].ident;
            self.root(name);
            if self.source == TranslationSource::Kernel
                && name == "Interpreter"
                && path.segments[1].ident != "nz_flags"
            {
                self.reject(path, "unexpected translated CPU function");
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if self.source != TranslationSource::Cpu
            && !attr.path().is_ident("cfg")
            && !attr.path().is_ident("inline")
        {
            self.reject(attr, "unexpected attribute in generated code");
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        match self.source {
            TranslationSource::Cpu => {
                let path = mac.path.segments.iter().map(|s| &s.ident);
                if !path.eq(["crate", "artifacts", "bytes"]) {
                    visit::visit_macro(self, mac);
                }
            }
            TranslationSource::Kernel | TranslationSource::Observation => {
                if self.source != TranslationSource::Kernel
                    || !mac.path.is_ident("unreachable")
                    || mac.parse_body::<syn::LitStr>().is_err()
                {
                    self.reject(mac, "unexpected macro in generated code");
                }
            }
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match self.source {
            TranslationSource::Observation if !literal_data(expr) => {
                self.reject(expr, "expected literal observation data");
            }
            TranslationSource::Kernel => self.kernel_expr(expr),
            TranslationSource::Cpu | TranslationSource::Observation => (),
        }
        visit::visit_expr(self, expr);
    }

    fn visit_pat_struct(&mut self, pattern: &'ast syn::PatStruct) {
        if self.source == TranslationSource::Kernel {
            self.reject(pattern, "unexpected destructuring in translated code");
        }
        visit::visit_pat_struct(self, pattern);
    }
}

fn literal_data(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) | Expr::Array(_) | Expr::Reference(_) => true,
        Expr::Path(p) => p.path.is_ident("Some") || p.path.is_ident("None"),
        Expr::Call(c) => matches!(&*c.func, Expr::Path(p) if p.path.is_ident("Some")),
        _ => false,
    }
}

impl TranslationCheck {
    // Generated paths still receive &mut Interpreter. Review accesses through
    // local aliases of the receiver too, independently of its variable name.
    fn kernel_expr(&mut self, expr: &Expr) {
        if let Expr::Field(f) = expr
            && let Member::Named(name) = &f.member
            && !matches!(
                name.to_string().as_str(),
                "regs" | "sys" | "x" | "sp" | "nzcv" | "executing_frame"
            )
        {
            self.reject(name, &format!("unexpected translated CPU field {name}"));
        }
        if let Expr::MethodCall(c) = expr
            && !generated_operation(&c.method.to_string())
        {
            self.reject(
                &c.method,
                &format!("unexpected translated operation {}", c.method),
            );
        }
    }
}

fn generated_operation(name: &str) -> bool {
    const CPU: &[&str] = &["eval", "original_code", "page_hit", "count", "pc", "read"];
    const MEMORY: &[&str] = &[
        "loop_commit",
        "loop_copy",
        "loop_load",
        "loop_output",
        "loop_word",
        "loop_read_word",
    ];
    const SLICE: &[&str] = &[
        "contains",
        "as_chunks",
        "as_chunks_mut",
        "copy_from_slice",
        "fill",
    ];
    const INTEGER: &[&str] = &[
        "rotate_right",
        "to_le_bytes",
        "wrapping_add",
        "wrapping_add_signed",
        "wrapping_sub",
    ];
    [CPU, MEMORY, SLICE, INTEGER]
        .iter()
        .any(|group| group.contains(&name))
}

fn check(source: TranslationSource, input: &str) -> syn::Result<()> {
    let file = syn::parse_file(input)?;
    let mut check = TranslationCheck {
        source,
        error: None,
    };
    check.visit_file(&file);
    check.error.map_or(Ok(()), Err)
}

fn scan(source: TranslationSource, path: &Path) -> anyhow::Result<()> {
    if source == TranslationSource::Cpu
        && matches!(
            path.file_stem().and_then(|s| s.to_str()),
            Some("test" | "tests")
        )
    {
        return Ok(());
    }
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            scan(source, &entry?.path())?;
        }
    } else if path.extension().is_some_and(|ext| ext == "rs")
        && let Err(error) = check(source, &std::fs::read_to_string(path)?)
    {
        anyhow::bail!("{}:{}: {error}", path.display(), error.span().start().line);
    }
    Ok(())
}

#[test]
fn cpu_execution_uses_only_local_dependencies() -> anyhow::Result<()> {
    for path in ["cpu", "batch.rs", "cache.rs", "translated.rs"] {
        scan(TranslationSource::Cpu, &Path::new("src/machine").join(path))?;
    }
    Ok(())
}

#[test]
fn generated_linux_uses_cpu_operations_and_literal_observation_data() -> anyhow::Result<()> {
    let dir = Path::new(crate::artifacts::DIRECTORY);
    scan(TranslationSource::Kernel, &dir.join("kernel.rs"))?;
    scan(TranslationSource::Observation, &dir.join("observation.rs"))
}

#[test]
fn new_dependencies_need_review() {
    for (source, code) in [
        (TranslationSource::Cpu, "use {std::fs as files, super::Op};"),
        (
            TranslationSource::Cpu,
            "fn f() { let _ = rustix::process::getpid(); }",
        ),
        (TranslationSource::Kernel, "fn f() { let _ = cpu.console; }"),
        (
            TranslationSource::Kernel,
            "fn f() { let Interpreter { disk, .. } = cpu; }",
        ),
        (
            TranslationSource::Kernel,
            "fn f() { cpu.attach_pending(); }",
        ),
        (
            TranslationSource::Kernel,
            "fn f() { Interpreter::attach_pending(cpu); }",
        ),
        (TranslationSource::Kernel, "fn f() { super::callback(); }"),
        (
            TranslationSource::Kernel,
            "fn f() { let _ = ::std::io::stdout(); }",
        ),
        (TranslationSource::Kernel, "fn f() { println!(); }"),
        (TranslationSource::Observation, "const PID: u64 = offset();"),
        (
            TranslationSource::Observation,
            "const PID: &str = include_str!(\"file\");",
        ),
    ] {
        syn::parse_file(code).expect("test case must be valid Rust syntax");
        assert!(check(source, code).is_err(), "{code}");
    }
}
