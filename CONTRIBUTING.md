# Contributing to Homebody

Thank you for contributing to Homebody. Before opening a pull request, please read [AGENTS.md](AGENTS.md) for the codebase architecture, Rust conventions, security requirements, and verification steps.

## Pull Request Checklist

- Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (`feat:`, `fix:`, `docs:`, `refactor:`, `chore:`, `test:`).
- Rebuild Tailwind CSS (`npm run css:build`) if you change `public/styles/tailwind.css` or templates.
- Verify formatting, lints, and tests pass locally:

```sh
export DATABASE_URL="postgres:///homebody"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Licensing & Contributor License Grant

Homebody uses two licenses in this repository:

- **`homebody-server`** (root repository): [PolyForm Shield License 1.0.0](LICENSE)
- **`crates/homebody-cli`**: [MIT License](crates/homebody-cli/LICENSE)

By submitting a pull request or other contribution to this repository, you confirm that:

1. You have the legal right to submit the contribution (it is your original work, or you have permission from your employer or the rights holder).
2. You grant **Bytebury LLC** a perpetual, worldwide, non-exclusive, royalty-free, irrevocable copyright and patent license to use, reproduce, modify, display, distribute, sublicense, and relicense your contribution under the repository's applicable license (PolyForm Shield 1.0.0 for `homebody-server`, MIT for `crates/homebody-cli`) as well as under commercial licenses offered by Bytebury LLC.

You retain copyright ownership of your own contributions.
