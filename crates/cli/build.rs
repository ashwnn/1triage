use std::path::{Path, PathBuf};
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn choose_commit(git_commit: Option<String>, fallback: Option<String>) -> String {
    git_commit
        .into_iter()
        .chain(fallback)
        .map(|value| value.trim().to_owned())
        .find(|value| !value.is_empty() && !value.contains(['\n', '\r']))
        .unwrap_or_else(|| "unknown".into())
}

fn main() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let commit = choose_commit(
        git(&root, &["rev-parse", "HEAD"]),
        std::env::var("TRIAGE_GIT_COMMIT").ok(),
    );
    let dirty = git(&root, &["status", "--porcelain"])
        .map(|status| if status.is_empty() { "false" } else { "true" })
        .unwrap_or("unknown");
    println!("cargo:rustc-env=TRIAGE_BINARY_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=TRIAGE_BINARY_GIT_DIRTY={dirty}");
    println!("cargo:rerun-if-env-changed=TRIAGE_GIT_COMMIT");
    for path in ["crates", "packs", "docs", "Cargo.toml", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    let git_dir = git(&root, &["rev-parse", "--absolute-git-dir"])
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".git"));
    let common = git(&root, &["rev-parse", "--git-common-dir"])
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        })
        .unwrap_or_else(|| git_dir.clone());
    for path in [
        git_dir.join("HEAD"),
        git_dir.join("index"),
        common.join("refs"),
        common.join("packed-refs"),
    ] {
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::choose_commit;

    #[test]
    fn git_commit_precedes_environment_and_unknown() {
        assert_eq!(
            choose_commit(Some(" head ".into()), Some("fallback".into())),
            "head"
        );
        assert_eq!(choose_commit(None, Some("fallback".into())), "fallback");
        assert_eq!(choose_commit(None, Some("\n".into())), "unknown");
        assert_eq!(choose_commit(Some("bad\nvalue".into()), None), "unknown");
    }
}
