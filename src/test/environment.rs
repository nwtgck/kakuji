use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};

// Check tokens inside macros (including concat!) and platform-specific code.
// This catches direct accesses without matching comments or guest scripts.
fn check(path: &Path, stream: TokenStream) {
    let mut tokens = stream.into_iter().peekable();
    while let Some(token) = tokens.next() {
        let name = match token {
            TokenTree::Group(group) => {
                check(path, group.stream());
                continue;
            }
            TokenTree::Ident(name) if name == "env" || name == "option_env" => name,
            _ => continue,
        };
        let Some(TokenTree::Punct(next)) = tokens.peek() else {
            continue;
        };
        let location = || format!("{}:{}", path.display(), name.span().start().line);
        match next.as_char() {
            '!' => assert_eq!(path, Path::new("src/artifacts.rs"), "{}", location()),
            ':' if name == "env" && next.spacing() == proc_macro2::Spacing::Joint => {
                if matches!(tokens.clone().nth(2), Some(TokenTree::Ident(member))
                    if member == "var" || member == "var_os" || member == "vars"
                        || member == "vars_os" || member == "home_dir")
                {
                    assert_eq!(path, Path::new("src/host/environment.rs"), "{}", location());
                }
            }
            _ => {}
        }
    }
}

#[test]
fn host_environment_reads_stay_centralized() -> anyhow::Result<()> {
    let mut dirs = vec![Path::new("src").to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|s| s == "rs") {
                check(&path, syn::parse_str(&std::fs::read_to_string(&path)?)?);
            }
        }
    }
    Ok(())
}
