//! Selecting and describing a command must not acquire the resources it names.
//! Check declarations and direct calls by spelling, including tokens visible
//! in macro arguments. This does not resolve types, expand macros or follow
//! indirect calls. The execution gate and the owners of open resources are
//! responsible for enforcing the selected permissions at runtime.
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::path::Path;
use syn::visit::{self, Visit};
use syn::{Block, Expr, FnArg, Ident, Pat, ReturnType, Signature, Type};

fn type_name(ty: &Type) -> Option<&Ident> {
    match ty {
        Type::Reference(r) => type_name(&r.elem),
        Type::Path(p) => Some(&p.path.segments.last()?.ident),
        _ => None,
    }
}

fn named(ty: &Type, name: &str) -> bool {
    type_name(ty).is_some_and(|id| id == name)
}

fn policy_name(name: &Ident) -> bool {
    name.to_string().ends_with("HostPolicy")
}

// Look through containers such as CliResult<CommandRequest<...>> or
// Option<FileCreateHostPolicy> without assuming any particular wrapper.
fn mentions(ty: &Type, matches: fn(&Ident) -> bool) -> bool {
    struct Names {
        matches: fn(&Ident) -> bool,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Names {
        fn visit_ident(&mut self, id: &'ast Ident) {
            self.found |= (self.matches)(id);
        }
    }
    let mut names = Names {
        matches,
        found: false,
    };
    names.visit_type(ty);
    names.found
}

#[derive(Default, PartialEq)]
enum Layer {
    #[default]
    Cli,
    Shared,
    Other,
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Ordinary,
    Report,
    Policy,
    Command,
}

struct Issue(Ident, &'static str);

#[derive(Default)]
struct SelectionCheck {
    layer: Layer,
    issues: Vec<Issue>,
}

impl SelectionCheck {
    fn inspect(layer: Layer, file: &syn::File) -> Vec<Issue> {
        let mut check = Self {
            layer,
            ..Self::default()
        };
        check.visit_file(file);
        check.issues
    }

    fn declaration<'a>(&mut self, name: &Ident, mut fields: impl Iterator<Item = &'a syn::Field>) {
        if self.layer == Layer::Other {
            if policy_name(name) {
                self.issues.push(Issue(
                    name.clone(),
                    "declare shared host permissions in host::policy",
                ));
            }
        } else if !policy_name(name)
            && (self.layer == Layer::Shared
                || fields.any(|field| {
                    // CommandRequest deliberately pairs C::HostPolicy with C::Input.
                    let reported = name == "CommandRequest"
                        && field.ident.as_ref().is_some_and(|id| id == "host_policy");
                    !reported && mentions(&field.ty, policy_name)
                }))
        {
            self.issues.push(Issue(
                name.clone(),
                "host permission types must end in HostPolicy",
            ));
        }
    }

    // Check policy methods wherever they are implemented. A resource owner
    // may take a policy argument and perform I/O in a separate function.
    fn function(&mut self, scope: Scope, sig: &Signature, block: &Block) {
        let request = matches!(&sig.output, ReturnType::Type(_, ty)
            if mentions(ty, |id| id == "CommandRequest"));
        let selected = self.layer == Layer::Shared
            || matches!(scope, Scope::Policy | Scope::Report)
            || (scope == Scope::Command && sig.ident != "execute")
            || sig.ident.to_string().contains("host_policy")
            || (self.layer == Layer::Cli
                && (request || sig.ident == "describe" || sig.ident == "select"))
            || sig.inputs.iter().any(|arg| {
                let FnArg::Typed(arg) = arg else { return false };
                mentions(&arg.ty, |id| {
                    id == "HostPolicyReport"
                        || id == "CommandLauncher"
                        || id == "DescribeHostPolicy"
                })
            });
        if selected {
            HostCalls {
                sig,
                report_impl: scope == Scope::Report,
                issues: &mut self.issues,
            }
            .visit_block(block);
        }
    }
}

impl<'ast> Visit<'ast> for SelectionCheck {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if item.ident != "test" && item.ident != "tests" {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.declaration(&item.ident, item.fields.iter());
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.declaration(&item.ident, item.variants.iter().flat_map(|v| &v.fields));
    }

    fn visit_use_rename(&mut self, import: &'ast syn::UseRename) {
        if policy_name(&import.ident) && !policy_name(&import.rename) {
            self.issues.push(Issue(
                import.rename.clone(),
                "keep the HostPolicy suffix on imports",
            ));
        }
    }

    fn visit_item_type(&mut self, alias: &'ast syn::ItemType) {
        if !policy_name(&alias.ident) && mentions(&alias.ty, policy_name) {
            self.issues.push(Issue(
                alias.ident.clone(),
                "keep the HostPolicy suffix on aliases",
            ));
        }
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        if f.attrs.iter().any(|a| a.path().is_ident("test")) {
            return;
        }
        self.function(Scope::Ordinary, &f.sig, &f.block);
        visit::visit_item_fn(self, f);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        let scope = if item.ident == "CliCommand" {
            Scope::Command
        } else {
            Scope::Ordinary
        };
        for entry in &item.items {
            if let syn::TraitItem::Fn(method) = entry
                && let Some(block) = &method.default
            {
                self.function(scope, &method.sig, block);
            }
        }
        visit::visit_item_trait(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let implemented = item
            .trait_
            .as_ref()
            .and_then(|(_, path, _)| path.segments.last());
        let scope = if named(&item.self_ty, "HostPolicyReport") {
            Scope::Report
        } else if type_name(&item.self_ty).is_some_and(policy_name) {
            Scope::Policy
        } else if implemented.is_some_and(|s| s.ident == "CliCommand") {
            Scope::Command
        } else {
            Scope::Ordinary
        };
        if let Some(last) = implemented
            && last.ident == "DescribeHostPolicy"
            && scope != Scope::Policy
        {
            self.issues.push(Issue(
                last.ident.clone(),
                "implement DescribeHostPolicy on a named ...HostPolicy type",
            ));
        }
        for entry in &item.items {
            match entry {
                syn::ImplItem::Fn(method) => self.function(scope, &method.sig, &method.block),
                // CliCommand enforces the signatures. Its execution-only Input
                // must not carry permissions invisible to the report.
                syn::ImplItem::Type(ty)
                    if scope == Scope::Command
                        && ty.ident == "Input"
                        && mentions(&ty.ty, policy_name) =>
                {
                    self.issues.push(Issue(
                        ty.ident.clone(),
                        "put permissions in CliCommand::HostPolicy",
                    ));
                }
                _ => (),
            }
        }
        visit::visit_item_impl(self, item);
    }
}

const MOVE_IO: &str = "move resource access to execution";

struct HostCalls<'a> {
    sig: &'a Signature,
    report_impl: bool,
    issues: &'a mut Vec<Issue>,
}

impl HostCalls<'_> {
    fn receiver(&self, receiver: &Expr, ty: &str) -> bool {
        let Expr::Path(path) = receiver else {
            return false;
        };
        if self.report_impl && ty == "HostPolicyReport" && path.path.is_ident("self") {
            return true;
        }
        self.sig.inputs.iter().any(|arg| {
            matches!(arg, FnArg::Typed(arg) if named(&arg.ty, ty)
                && matches!(&*arg.pat, Pat::Ident(pat) if path.path.is_ident(&pat.ident)))
        })
    }

    fn call(&mut self, name: &Ident) {
        const ACCESS: &[&[&str]] = &[
            &["open", "openat", "open_image", "create", "create_new"],
            &["read", "read_dir", "read_to_string", "read_link"],
            &["remove_file", "rename", "create_dir", "create_dir_all"],
            &["exists", "try_exists", "is_file", "is_dir"],
            &["metadata", "symlink_metadata", "canonicalize"],
            &["connect", "connect_timeout", "bind", "to_socket_addrs"],
            &["stdin", "reserve_stdin", "check_stdout", "is_terminal"],
            &["isatty", "stdio_shares_terminal", "tty"],
            &["spawn", "current_exe", "current_executable", "current_dir"],
            &["var", "var_os", "vars", "vars_os"],
        ];
        if ACCESS.iter().any(|group| group.iter().any(|&s| name == s)) {
            self.issues.push(Issue(name.clone(), MOVE_IO));
        }
    }

    fn macro_calls(&mut self, tokens: TokenStream) {
        let mut previous = None;
        for token in tokens {
            if let TokenTree::Group(group) = &token {
                if group.delimiter() == Delimiter::Parenthesis
                    && let Some(TokenTree::Ident(name)) = &previous
                {
                    self.call(name);
                }
                self.macro_calls(group.stream());
            }
            previous = Some(token);
        }
    }
}

impl<'ast> Visit<'ast> for HostCalls<'_> {
    // An exhaustive destructure lets rustc flag a new permission field.
    // This checks existing patterns only. It cannot prove report contents.
    fn visit_pat_struct(&mut self, pat: &'ast syn::PatStruct) {
        if self.sig.ident == "describe_host_policy"
            && pat.rest.is_some()
            && let Some(last) = pat.path.segments.last()
            && (last.ident == "Self" || policy_name(&last.ident))
        {
            self.issues.push(Issue(
                last.ident.clone(),
                "list every field of the reported policy",
            ));
        }
        visit::visit_pat_struct(self, pat);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*call.func
            && let Some(segment) = p.path.segments.last()
        {
            let module = p.path.segments.iter().rev().nth(1);
            if module.is_some_and(|s| s.ident == "fs") {
                self.issues.push(Issue(segment.ident.clone(), MOVE_IO));
            } else {
                self.call(&segment.ident);
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        // HostPolicyReport::connect describes an endpoint. StdioHostPolicy::stdin is a bool.
        let description =
            call.method == "connect" && self.receiver(&call.receiver, "HostPolicyReport");
        if !description && call.method != "stdin" {
            self.call(&call.method);
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_calls(mac.tokens.clone());
    }
}

fn sources(
    root: &str,
    mut check: impl FnMut(&Path, Layer, &syn::File) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut dirs = vec![Path::new(root).to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if matches!(
                path.file_stem().and_then(|s| s.to_str()),
                Some("test" | "tests")
            ) {
                continue;
            }
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|s| s == "rs") {
                let source = std::fs::read_to_string(&path)?;
                // Only policy references or declarations matter outside these layers.
                let layer = if path.starts_with("src/cli") {
                    Layer::Cli
                } else if path.starts_with("src/host/policy") {
                    Layer::Shared
                } else if source.contains("HostPolicy") || source.contains("host_policy") {
                    Layer::Other
                } else {
                    continue;
                };
                check(&path, layer, &syn::parse_file(&source)?)?;
            }
        }
    }
    Ok(())
}

#[test]
fn selection_and_reporting_do_not_acquire_host_resources() -> anyhow::Result<()> {
    let mut errors = Vec::new();
    sources("src", |path, layer, file| {
        for Issue(name, message) in SelectionCheck::inspect(layer, file) {
            errors.push(format!(
                "{}:{}: {name}: {message}",
                path.display(),
                name.span().start().line
            ));
        }
        Ok(())
    })?;
    errors.sort();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}

fn expect(layer: Layer, code: &str, expected: &str) -> syn::Result<()> {
    let issues = SelectionCheck::inspect(layer, &syn::parse_file(code)?);
    let names = issues
        .iter()
        .map(|issue| issue.0.to_string())
        .collect::<Vec<_>>();
    assert_eq!(names.join(" "), expected);
    Ok(())
}

#[test]
fn detects_eager_access_but_allows_reporting_and_execution() -> syn::Result<()> {
    expect(
        Layer::Cli,
        r#"
        fn choose(launcher: policy::CommandLauncher) {
            launcher.dispatch(Args::new(File::open(path), streams.tty()));
        }
        fn select() { path.exists(); fs::write(path, data); }
        impl DescribeHostPolicy for DemoHostPolicy {
            fn describe_host_policy(&self, out: &mut HostPolicyReport<W>) { out.connect(addr); file.metadata(); }
        }
        fn streams(out: &mut HostPolicyReport<W>) { ensure!(io::stdin().is_terminal()); }
        impl<W> HostPolicyReport<W> { fn helper(&self) { self.connect(addr); TcpStream::connect(addr); } }
        fn worker(launcher: CommandLauncher) { launcher.worker(prepare(File::open(path))); }
        fn write(plan: &impl DescribeHostPolicy) { writeln!(out, "metadata()"); path.is_file(); }
    "#,
        "open tty exists write metadata stdin is_terminal connect open is_file",
    )?;
    expect(
        Layer::Cli,
        r#"
        struct CommandRequest<C: CliCommand> { host_policy: C::HostPolicy, input: C::Input }
        trait CliCommand { fn stdout_on_error(&self) { check_stdout(); } }
        impl CliCommand for Args {
            type HostPolicy = DemoHostPolicy;
            type Input = Vec<String>;
            fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> { env::var_os("TERM"); }
            fn stdout_on_error(&self) { io::stdout().is_terminal(); }
            fn execute(_: ExecutionPermit, _: Self::HostPolicy, _: Self::Input) { File::open(path); }
        }
        fn choose_again() -> CliResult<CommandRequest<Args>> { fs::read_dir(dir); }
        impl policy::CliCommand for Bad { type Input = Option<FileReadHostPolicy>; }
        impl CliCommand for Worse { type Input = (String, Self::HostPolicy); }
    "#,
        "check_stdout var_os is_terminal read_dir Input Input",
    )
}

#[test]
fn keeps_host_permissions_visible_and_io_in_resource_owners() -> syn::Result<()> {
    expect(
        Layer::Cli,
        r#"
        use crate::host::policy::{FileReadHostPolicy as Read, FileCreateHostPolicy as NewHostPolicy};
        type Hidden = &'static files::FileReadHostPolicy;
        type Logs = Vec<LogCreateHostPolicy>;
        struct Input { log: Option<LogCreateHostPolicy> }
        enum Source { Local(FileReadHostPolicy) }
        impl DescribeHostPolicy for Launch {}
        struct RequestHostPolicy { log: LogCreateHostPolicy }
        impl DescribeHostPolicy for RequestHostPolicy {
            fn describe_host_policy(&self) { let Self { .. } = self; }
        }
    "#,
        "Read Hidden Logs Input Source DescribeHostPolicy Self",
    )?;
    expect(
        Layer::Shared,
        r#"
        struct FileRead;
        enum EndpointHostPolicy { Local }
        fn helper() { TcpStream::connect(addr); }
    "#,
        "FileRead connect",
    )?;
    expect(
        Layer::Other,
        r#"
        struct OtherHostPolicy;
        impl FileReadHostPolicy { fn acquire(&self) { File::open(self.path()); } }
        fn acquire(policy: FileReadHostPolicy) { File::open(policy.path()); }
    "#,
        "OtherHostPolicy open",
    )
}

// Host grants are shared across CLI syntaxes. Keep the declarations free
// of parser options and display types, including under other target cfgs.
#[test]
fn host_grants_are_independent_of_the_cli() -> anyhow::Result<()> {
    #[derive(Default)]
    struct CliDependency(Option<Ident>);

    impl<'ast> Visit<'ast> for CliDependency {
        fn visit_ident(&mut self, id: &'ast Ident) {
            if matches!(
                id.to_string().as_str(),
                "cli"
                    | "clap"
                    | "HostPolicyReport"
                    | "HostOperation"
                    | "DescribeHostPolicy"
                    | "CliCommand"
                    | "CommandLauncher"
                    | "CommandOutcome"
                    | "CommandRequest"
                    | "ExecutionPermit"
            ) {
                self.0.get_or_insert_with(|| id.clone());
            }
        }
    }

    sources("src/host/policy", |path, _, file| {
        let mut dependency = CliDependency::default();
        dependency.visit_file(file);
        if let Some(id) = dependency.0 {
            anyhow::bail!(
                "{}:{}: keep {id} in the command layer",
                path.display(),
                id.span().start().line
            );
        }
        Ok(())
    })
}
