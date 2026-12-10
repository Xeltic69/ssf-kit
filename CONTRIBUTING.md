# Contributing

Thanks for helping. Issues and pull requests are welcome.

* Run `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings` and
  `cargo test --all-features` before opening a pull request.
* Behaviour must follow the published specifications (SSF 1.0, CAEP 1.0, RISC 1.0, RFC 8417,
  RFC 8935, RFC 8936, RFC 9493). Cite the section you implement in a comment. Where the spec is
  ambiguous, document the assumption in the README.
* New spec examples go to `tests/vectors/` as JSON files (see `tests/vectors/README.md`); they are
  plain data so that ports in other languages can reuse them.
* Keys in `tests/keys/` are test-only. Never commit real keys or secrets.
