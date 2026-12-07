# Contributing to QuantVibe Trade Gateway

Thank you for contributing! QuantVibe Trade Gateway is an Apache-2.0 open-source pure-Rust execution gateway with strict security and correctness invariants.

## Contribution Rules

1. **Permissive Commercial-Friendly Dependencies Only:**
   - All runtime dependencies MUST use permissive licenses (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`).
   - Copyleft or source-available licenses (`GPL-*`, `AGPL-*`, `SSPL`, `BUSL`, `MPL-*`) are not permitted in runtime dependencies.
   - Verify before opening a PR using `cargo metadata --format-version 1`.

2. **Zero-Leak Credential & Security Hygiene:**
   - Never add any API endpoint, UI toggle, log line, or `Debug`/`Serialize` implementation that can reveal saved broker keys or tokens — not even partial prefixes or suffixes.
   - Always store secret material in `gateway_core::SecretString` and scrub error bodies via `gateway_core::dlp::sanitize_error_body`.
   - Never commit real credentials, `.env` files, or `.vault` fixtures.

3. **Canonical Symbol Invariant (`BRK.B` / `BF.B`):**
   - Use `gateway_core::symbol::canonicalize_symbol` on all inbound broker data and `gateway_core::symbol::to_dot_share_class_symbol` on outbound broker wire formats that require dotted US share classes.
   - Preserve international suffixes (`.T`, `.L`, `.V`, `.F`, `.S`, `.HK`, `.TO`, `.SS`, `.SZ`) and OCC option contracts.

4. **Required Pre-PR Verification:**
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
