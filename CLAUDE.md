# ONWAI_n3gpp: notes for Claude Code

Rust library for non-3GPP access (TS 24.502, TS 24.302): IKEv2, EAP, ESP and the framing inside the tunnels; codec, crypto and
verification, no state machines.
**Read `README.md` first**: scope, layout and the step checklist (keep it ticked). `docs/specs.md` says which specs are local.

## Rules of the repo
- **Commit after every step** of the README checklist. **Do not push unless asked.**
- Every crate is `#![forbid(unsafe_code)]`.
- Write the code from the specifications and RFCs, not from other IKE, IPsec or core-network implementations; do not copy or
  translate them and do not name other core-network projects in code, docs, test data or commit messages.
- The specs live in `/home/sebastian/workspace/specs/TS_spec/` (RFCs in `rfc/ike/`) and are **not vendored**; never commit
  extracted spec text.
- Each codec has a doc comment naming the clause and a test vector written from the figure, not produced by our encoder.
- Nothing is lost: what we cannot decode stays as raw bytes and re-encodes identically.
- Reuse ONWAI_security for 3GPP keys and EAP; do not write them again. For NAS messages and NAS-coded values use ONWAI_NAS
  (`onwai_n3gpp::nas`); the codec crates keep them as octets so that they re-encode as received.
- Rules from documents that are not local are marked **verify**.
- Cryptography: no own primitives (RustCrypto crates), randomness is given by the caller or the OS, secrets are zeroized and
  never printed, comparisons of MACs are constant time. Never commit keys or captures.
- Before each commit: fmt, clippy `-D warnings`, tests, rustdoc `-D warnings`. `export PATH=$HOME/.cargo/bin:$PATH` first.
- Python tools run as `python3 -I`, stdlib only; the host has no pip.
- `tshark` cannot read files under the workspace (confinement); copy captures to the scratchpad first.
