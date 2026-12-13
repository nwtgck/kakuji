// Parse Rust source so this check also sees code for other target platforms.
// Integration tests and test-only modules may return anyhow::Result.
use std::collections::BTreeSet;
use std::path::Path;
use syn::visit::{self, Visit};
use syn::{Attribute, Item, ReturnType, Type, UseTree};

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|name| name == "test"))
    })
}

#[derive(Default)]
struct Check {
    modules: BTreeSet<String>,
    types: BTreeSet<String>,
    lines: BTreeSet<usize>,
    errors: BTreeSet<String>,
    conversions: Vec<(String, usize)>,
}

impl Check {
    fn imports(&mut self, tree: &UseTree, from_anyhow: bool) {
        let (name, local) = match tree {
            UseTree::Name(name) => (&name.ident, &name.ident),
            UseTree::Rename(name) => (&name.ident, &name.rename),
            UseTree::Path(path) => return self.imports(&path.tree, path.ident == "anyhow"),
            UseTree::Group(group) => {
                for item in &group.items {
                    self.imports(item, from_anyhow);
                }
                return;
            }
            UseTree::Glob(glob) => {
                if from_anyhow {
                    self.lines.insert(glob.star_token.span.start().line);
                }
                return;
            }
        };
        if name == "anyhow" || (from_anyhow && name == "self") {
            self.modules.insert(local.to_string());
        } else if from_anyhow && (name == "Result" || name == "Error") {
            self.types.insert(local.to_string());
        }
    }

    fn check_type(&mut self, ty: &Type) {
        struct Paths<'a>(&'a mut Check);
        impl<'ast> Visit<'ast> for Paths<'_> {
            fn visit_type_path(&mut self, ty: &'ast syn::TypePath) {
                let mut parts = ty.path.segments.iter().rev();
                if let Some(last) = parts.next() {
                    let name = &last.ident;
                    let forbidden = match parts.next() {
                        Some(parent) => {
                            (name == "Result" || name == "Error")
                                && self.0.modules.contains(&parent.ident.to_string())
                        }
                        None => self.0.types.contains(&name.to_string()),
                    };
                    if forbidden {
                        self.0.lines.insert(name.span().start().line);
                    }
                }
                visit::visit_type_path(self, ty);
            }
        }
        Paths(self).visit_type(ty);
    }

    fn conversion(&mut self, ty: &Type) {
        self.check_type(ty);
        if let Type::Path(path) = ty
            && let Some(segment) = path.path.segments.last()
        {
            let name = &segment.ident;
            self.conversions
                .push((name.to_string(), name.span().start().line));
        }
    }

    fn kernel_conversion(&mut self, ty: &Type) {
        // A blanket conversion here would make an ordinary failure fatal
        // at any kernel call site that uses the question mark operator.
        let allowed = matches!(ty, Type::Path(t) if t.path.segments.last()
            .is_some_and(|s| s.ident == "DiagnosticError" || s.ident == "KernelMemoryError"));
        if !allowed {
            self.lines
                .insert(syn::spanned::Spanned::span(ty).start().line);
        }
    }

    fn items(&mut self, items: &[Item]) {
        let modules = self.modules.clone();
        let types = self.types.clone();
        for item in items {
            if let Item::Use(item) = item
                && !test_only(&item.attrs)
            {
                self.imports(&item.tree, false);
            }
        }
        for item in items {
            self.visit_item(item);
        }
        self.modules = modules;
        self.types = types;
    }
}

impl<'ast> Visit<'ast> for Check {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Mod(m) => &m.attrs,
            Item::Enum(e) => &e.attrs,
            Item::Struct(s) => &s.attrs,
            Item::Fn(f) => &f.attrs,
            Item::Impl(i) => &i.attrs,
            Item::Trait(t) => &t.attrs,
            Item::Type(t) => &t.attrs,
            _ => return,
        };
        if test_only(attrs) {
            return;
        }
        let name = match item {
            Item::Enum(e) => Some(&e.ident),
            // These two leaf structs describe failures of the translated
            // kernel itself. Turning either into an enum revokes the exception.
            Item::Struct(s) if s.ident == "DiagnosticError" || s.ident == "KernelMemoryError" => {
                None
            }
            Item::Struct(s) => Some(&s.ident),
            _ => None,
        };
        if let Some(name) = name
            && name.to_string().ends_with("Error")
        {
            self.errors.insert(name.to_string());
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, items)) = &m.content {
                    self.items(items);
                }
            }
            Item::Type(t) => self.check_type(&t.ty),
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        if !test_only(&field.attrs) && field.attrs.iter().any(|attr| attr.path().is_ident("from")) {
            self.conversion(&field.ty);
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if item.ident == "KernelError" {
            for field in item.variants.iter().flat_map(|v| v.fields.iter()) {
                if field.attrs.iter().any(|a| a.path().is_ident("from")) {
                    self.kernel_conversion(&field.ty);
                }
            }
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if let Some((_, path, _)) = &item.trait_
            && let Some(last) = path.segments.last()
            && last.ident == "From"
            && let syn::PathArguments::AngleBracketed(args) = &last.arguments
            && let Some(syn::GenericArgument::Type(ty)) = args.args.first()
        {
            if let Type::Path(target) = item.self_ty.as_ref()
                && target
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "KernelError")
            {
                self.kernel_conversion(ty);
            }
            self.conversion(ty);
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if !test_only(&f.attrs) {
            visit::visit_impl_item_fn(self, f);
        }
    }

    fn visit_trait_item_fn(&mut self, f: &'ast syn::TraitItemFn) {
        if !test_only(&f.attrs) {
            visit::visit_trait_item_fn(self, f);
        }
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        if !test_only(&item.attrs) {
            self.check_type(&item.ty);
        }
    }

    fn visit_return_type(&mut self, output: &'ast ReturnType) {
        if let ReturnType::Type(_, ty) = output {
            self.check_type(ty);
        }
    }
}

fn check_source(source: &str) -> syn::Result<Check> {
    let file = syn::parse_file(source)?;
    let mut check = Check::default();
    if !test_only(&file.attrs) {
        check.modules.insert("anyhow".into());
        check.items(&file.items);
    }
    Ok(check)
}

// An automatic conversion from an operation's error would let callers
// bypass the match that decides whether to retry, signal or abort.
#[derive(Default)]
struct Report {
    found: Vec<String>,
    errors: BTreeSet<String>,
    conversions: Vec<(String, String)>,
}

impl Report {
    fn record(&mut self, path: &Path, check: Check) {
        let location = |line| format!("{}:{line}", path.display());
        self.found.extend(check.lines.into_iter().map(location));
        // The CLI reports failures after the runtime has handled them.
        if path.starts_with("src") && !path.starts_with("src/cli") {
            self.errors.extend(check.errors);
            self.conversions.extend(
                check
                    .conversions
                    .into_iter()
                    .map(|(name, line)| (name, location(line))),
            );
        }
    }

    fn violations(mut self) -> Vec<String> {
        for (name, site) in self.conversions {
            if self.errors.contains(&name) {
                self.found
                    .push(format!("{site} implicit conversion from {name}"));
            }
        }
        self.found.sort();
        self.found
    }
}

fn scan(path: &Path, report: &mut Report) -> anyhow::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let path = entry?.path();
            if !matches!(
                path.file_stem().and_then(|s| s.to_str()),
                Some("test" | "tests")
            ) {
                scan(&path, report)?;
            }
        }
    } else if path.extension().is_some_and(|ext| ext == "rs") {
        let source = std::fs::read_to_string(path)?;
        report.record(path, check_source(&source)?);
    }
    Ok(())
}

#[test]
fn implementation_returns_typed_errors() -> anyhow::Result<()> {
    let mut report = Report::default();
    for path in [
        "src",
        "build.rs",
        "guest/init/src",
        "tools/kernel-build/src",
    ] {
        scan(Path::new(path), &mut report)?;
    }
    let generated = Path::new(crate::artifacts::DIRECTORY);
    for name in [
        "boot",
        "memblock",
        "initramfs",
        "elf",
        "exec",
        "init-process",
        "syscalls",
    ] {
        scan(&generated.join(format!("{name}.rs")), &mut report)?;
    }
    let found = report.violations();
    assert!(
        found.is_empty(),
        "Return typed errors and keep conversions from anyhow and runtime errors explicit:\n{}",
        found.join("\n")
    );
    Ok(())
}

#[test]
fn check_reports_signatures_and_aliases_but_allows_fields_and_tests() -> anyhow::Result<()> {
    let source = r#"use anyhow::{Result as R, Error as E};
fn f() -> R<()> { todo!() }
impl T { fn g() -> Result<(), E> { todo!() } }
trait T { fn h() -> ::anyhow::Result<i32>; }
type A<T> = anyhow::Result<T>;
mod nested { use anyhow as a; fn i() -> a::Result<()> { todo!() } }
enum Failure { Other(anyhow::Error) }
#[test] fn t() -> anyhow::Result<()> { Ok(()) }
#[cfg(test)] mod tests { fn run() -> R<()> { Ok(()) } }
fn regular() -> std::io::Result<()> { Ok(()) }
enum Implicit { Other(#[from] anyhow::Error) }
impl From<E> for Failure { fn from(value: E) -> Self { Self::Other(value) } }
struct Wrapper(#[from] E);
enum Explicit { Other(#[source] E), Io(#[from] std::io::Error) }
"#;
    assert_eq!(
        check_source(source)?.lines,
        BTreeSet::from([2, 3, 4, 5, 6, 11, 12, 13])
    );
    Ok(())
}

#[test]
fn runtime_errors_require_explicit_conversion_across_modules() -> anyhow::Result<()> {
    let mut report = Report::default();
    report.record(
        Path::new("src/worker.rs"),
        check_source(
            r#"enum Outer {
    Implicit(#[from] crate::io::ReadError),
    Explicit(#[source] ReadError),
    External(#[from] std::io::Error),
}
impl From<WriteError> for Outer {}
#[cfg(test)] impl From<ReadError> for Outer {}"#,
        )?,
    );
    report.record(
        Path::new("src/io.rs"),
        check_source("enum ReadError {} struct WriteError;")?,
    );
    report.record(
        Path::new("src/cli/error.rs"),
        check_source("struct Report(#[from] ReadError);")?,
    );
    assert_eq!(
        report.violations(),
        [
            "src/worker.rs:2 implicit conversion from ReadError",
            "src/worker.rs:6 implicit conversion from WriteError",
        ]
    );
    Ok(())
}

#[test]
fn kernel_rejects_blanket_conversions_from_external_errors() -> anyhow::Result<()> {
    let source = r#"enum KernelError {
    Memory(#[from] crate::guest::memory::KernelMemoryError),
    Diagnostic(#[from] crate::diagnostic::DiagnosticError),
    Io(#[from] std::io::Error),
    Explicit(#[source] std::io::Error),
}
impl From<std::num::TryFromIntError> for crate::kernel::KernelError {}
"#;
    assert_eq!(check_source(source)?.lines, BTreeSet::from([4, 7]));
    Ok(())
}
