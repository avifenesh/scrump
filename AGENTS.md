## Rust development

The stable toolchain runs the full suite. On x86_64 Linux, Cranelift also passed the workspace tests. To try it locally, install the nightly component and select it for this command.

```bash
rustup component add rustc-codegen-cranelift-preview --toolchain nightly
CARGO_UNSTABLE_CODEGEN_BACKEND=true CARGO_PROFILE_DEV_CODEGEN_BACKEND=cranelift cargo +nightly nextest run --locked --workspace
```
