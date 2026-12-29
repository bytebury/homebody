use std::path::Path;
use std::process::Command;

fn main() {
    // Ensure Cargo always re-runs `sqlx::migrate!("./migrations")` and Askama
    // template compilation whenever migrations or templates are added/edited.
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=templates");
    println!("cargo:rerun-if-env-changed=APP_VERSION");
    println!("cargo:rerun-if-env-changed=GIT_HASH");

    // In local Git checkouts where `APP_VERSION` wasn't injected via Docker
    // build-args, resolve the latest semver tag so the UI never drifts behind.
    if Path::new(".git").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
        println!("cargo:rerun-if-changed=.git/refs/tags");
        if std::env::var("APP_VERSION")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
            && let Some(tag) = detect_git_tag()
        {
            println!("cargo:rustc-env=HOMEBODY_GIT_TAG={tag}");
        }
    }
}

fn detect_git_tag() -> Option<String> {
    let run = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(String::from)
    };

    run(&["describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"])
        .or_else(|| run(&["tag", "-l", "v[0-9]*", "--sort=-v:refname"]))
}
