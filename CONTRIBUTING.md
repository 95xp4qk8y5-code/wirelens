# Contributing to wirelens

Thank you for your interest in contributing to `wirelens`!

## Development Setup

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Pull Request Guidelines

- Keep the binary pure Rust with **zero OpenSSL system library dependencies**.
- Add deterministic offline unit/integration tests in `tests/integration.rs` for any new parser or diagnostic rule.
- Ensure all terminal status indicators include explicit text badges (`[OK]`, `[INFO]`, `[WARN]`, `[FAIL]`) and respect `NO_COLOR`.
