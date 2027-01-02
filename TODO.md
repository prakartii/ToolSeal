# TODO

A tick means the code is written, its tests pass and the docs are updated. Update this file in the same commit as the work.

The acceptance check for each roadmap task is in [docs/ROADMAP.md](docs/ROADMAP.md). Phases: P0 setup, P1 MVP, P2 core, P3 evaluation, P4 stretch.

## Setup and docs

- [x] Project scaffold, build files, `make test` and `make lint` (P0)
- [x] Example config, `toolseal.example.toml` (P0)
- [x] Architecture, threat model, roadmap and evaluation plan (P0)
- [x] Architecture diagram in the README (P0)
- [ ] Assign an owner to each workstream, and set dates (P0)

## A. Crypto core

- [x] `models.py`: shared models for tool, manifest and verdict (P0)
- [x] `canonical.py`: NFKC, hidden character checks, RFC 8785 (P1)
- [x] `manifest.py`: reduce a tool to four fields and hash it (P1)
- [x] `crypto.py`: Ed25519 sign and verify with domain prefix (P1)
- [x] `merkle.py`: tree and inclusion proofs (P1)
- [x] `pinstore.py`: SQLite pins, version counter, field-level diff (P1)
- [ ] `merkle.py`: consistency proofs (P2)
- [ ] Keystore, key IDs, rotation, revocation (P2)

## B. Transparency and audit

- [ ] Log service: append, tree head, proofs (P2)
- [ ] Signed tree heads (P2)
- [ ] Log client library (P2)
- [ ] Monitor and tree head comparison (P2)
- [ ] Split-view test mode (P2)
- [ ] `audit.py`: hash chain (P2)
- [ ] Periodic signed checkpoints (P2)

## C. Gateway and network

- [ ] Notes on the installed `mcp` SDK (P0)
- [x] Stdio proxy: client side and upstream side (P1). One upstream for now.
- [x] Forward only the canonical tool (P1)
- [x] Policy engine, fail closed (P1). Checks signature and pin. Add each new check as it is built.
- [x] `list_changed` handling (P1)
- [ ] CLI: `init`, `keygen`, `sign`, `verify`, `approve`, `scan`, `run` (P1)
- [ ] CLI: `audit verify`, `log verify` (P2)
- [ ] HTTP/SSE transport (P2)
- [ ] MITM tampering proxy (P2)
- [ ] mTLS or certificate pinning (P2)
- [ ] Wireshark demo notes (P2)

## D. Detection and data

- [ ] `detect/unicode.py`: invisible, bidi and homoglyph checks (P1). `find_hidden` in `canonical.py` covers invisible and bidi. Homoglyphs are left.
- [ ] `detect/rules.py`: English rules over all fields (P1)
- [ ] Hindi and Hinglish lexicon (P2)
- [ ] Base64 and encoded payload detection (P2)
- [ ] `detect/llm.py`: Ollama judge, strict JSON (P2)
- [ ] `detect/pipeline.py`: rules first, LLM only for ambiguous tools (P2)
- [ ] `attest.py`: signed attestation and threshold check (P2)
- [ ] Clean dataset, at least 150 samples (P3)
- [ ] Poisoned dataset, at least 150 samples (P3)

## E. Runtime, demos and evaluation

- [ ] `runtime/args.py`: argument schema validation (P1)
- [ ] `runtime/secrets.py`: secret patterns and entropy (P1)
- [ ] `runtime/egress.py`: host and path allowlists (P1)
- [ ] `runtime/output_scan.py`: scan tool results (P2)
- [x] Demo server: `clean_weather` (P1)
- [x] Demo server: `poisoned_weather` (P1)
- [x] Demo server: `rugpull_calc` (P1)
- [ ] Demo server: `shadow_mail` (P1)
- [x] Demo 1: baseline, no ToolSeal (P1)
- [ ] Demo 2: poisoned server blocked (P1)
- [x] Demo 3: rug pull (P1)
- [ ] Demo 4: shadowing (P1/P2)
- [ ] Demo 5: MITM (P2)
- [ ] Demo 6: split view (P2)
- [ ] `eval/run_detection.py` (P3)
- [ ] Ablations and adaptive-attacker test (P3)
- [ ] `eval/bench_latency.py` (P3)
- [ ] Report figures (P3)

## Open questions for the team

- [ ] Allow the emoji marker U+FE0F in descriptions? It is blocked now, so a tool with some common emoji is blocked.
- [ ] Allow the joiners U+200C and U+200D, which some Hindi text needs?
- [ ] Add a config key for allowed hidden characters. The code accepts a list, but the config has no key for it.
- [ ] Decide what to do with the server-level `instructions` text in MCP. The gateway does not forward it now. Confirm this choice.
- [ ] Remove the registration numbers from the README? The repo is public.
- [ ] Re-read the MCP spec for a native signed manifest (`docs/ARCHITECTURE.md`, section 4, item 2).
- [ ] Do the literature check and cite related work properly.
- [ ] Decide if the course needs a hand-drawn architecture diagram.

## Stretch, only if time allows

- [ ] Signed capability tokens per call (P4)
- [ ] Taint tracking between tools (P4)
- [ ] Mutual TLS (P4), if P2 used certificate pinning
- [ ] ProVerif or Tamarin model (P4)
