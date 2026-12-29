fn main() {
    // Ensure Cargo always re-runs `sqlx::migrate!("./migrations")` and Askama
    // template compilation whenever migrations or templates are added/edited.
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=templates");
}
