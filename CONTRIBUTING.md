# Contributing

Use the stable Rust toolchain and keep `Cargo.lock` in sync with dependency changes.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo check --locked --no-default-features --lib
```

For protocol changes, include the affected RFC section and the interoperability result. For forwarding or queue changes, use the [load test](README.md#testing-and-performance) and report the operating system, socket buffer, workload, loss, and p99 RTT. Keep local TLS keys and certificates outside tracked paths.

The project site lives in `site/`. Open `site/index.html` or serve the directory locally with `python -m http.server 8000 --directory site`.

The [Pages workflow](.github/workflows/pages.yml) publishes `site/` from `main` once the GitHub repository uses **GitHub Actions** as its Pages source.
