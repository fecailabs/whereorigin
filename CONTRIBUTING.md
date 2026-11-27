# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Guidelines

- Keep the code warning-free; `cargo clippy` must pass with no warnings.
- Run `cargo fmt` before committing.
- Add tests for new parsing, scoring or classification logic.
- Prefer small, focused pull requests with a clear description of intent.
- New providers belong in `src/providers.rs`; new intelligence sources belong under
  `src/recon/api/`; new active modules belong under `src/recon/`.

## Scope and conduct

This project is for authorised security testing and research. Do not submit features
whose only purpose is to facilitate unauthorised access, and keep all testing limited to
assets you are permitted to assess.
