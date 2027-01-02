# CLAUDE.md

Working instructions for AI coding sessions on this repo.

## Project summary

- ToolSeal is a gateway between an MCP client (AI agent) and MCP servers.
- It verifies tool manifests (canonical form, Ed25519 signatures, Merkle pinning, transparency log, scanner attestation).
- It scans tool text for poisoning, and checks call arguments and results at run time.
- Course project: BCSE309P, VIT Vellore, Team 6. Five people, five workstreams (A to E, see `docs/ROADMAP.md`).
- Status: `models.py`, `canonical.py`, `manifest.py`, `crypto.py` (sign and verify only), `merkle.py` (no consistency proofs yet) and `pinstore.py` are done. So are the demo servers `clean_weather`, `poisoned_weather` and `rugpull_calc`, and a basic gateway for one stdio upstream (signature and pin checks only). Other modules are empty stubs.

## Tech stack

Python 3.11+, `mcp` (>=2.4,<3), `cryptography`, `jsonschema`, `httpx`, `fastapi`, `uvicorn`, `pydantic`, `typer`, `rfc8785`. SQLite for pins. Ollama for the optional LLM judge. Dev: `pytest`, `pytest-benchmark`, `ruff`, `mypy`.

## Repo layout

```
src/toolseal/   models, canonical, manifest, crypto, merkle, pinstore, attest, audit, cli
  tlog/ detect/ runtime/ gateway/
servers/        demo upstream MCP servers (some malicious, demo only)
mitm/           tampering proxy for the network demo
eval/           dataset/, run_detection.py, bench_latency.py, results/
demo/           scripted scenarios and fake secrets
tests/  docs/
```

## Commands

```
make setup            install in editable mode with dev extras
make test             run pytest
make lint             ruff and mypy
make demo-baseline    demo 1 (no ToolSeal)
make demo-blocked     demo 2
make demo-rugpull     demo 3
make demo-shadow      demo 4
make demo-mitm        demo 5
make demo-splitview   demo 6
make eval             detection metrics and latency
```

Only demos 1 and 3 exist. The other demos and the eval scripts do not exist yet. `toolseal` CLI commands: `init`, `keygen`, `sign`, `verify`, `approve`, `scan`, `run`, `audit verify`, `log verify` (planned).

## Conventions

- Type hints everywhere. `ruff` clean. Small functions. Docstrings say what and why.
- Every module has unit tests. Security checks need a passing and a failing case.
- Include test vectors for canonicalization and Merkle proofs.
- Plain, specific comments and docs. Short sentences. No filler, no hype, no emoji.
- One config file: `toolseal.toml` (git-ignored). Example: `toolseal.example.toml`.

## Rules

1. **Demo safety.** All secrets are fake (`demo/fake_home/...`, keys with an obvious prefix). The attacker sink is a localhost listener. Malicious demo servers are named and commented as demo-only and never contact the internet. Do not write or run anything that attacks real systems.
2. **Never commit** real keys, tokens, `.env` files or the keystore folder.
3. **Fail closed** in all security code. No bypass flag that is on by default.
4. **No invented facts.** Do not claim results, speeds or detection rates that have not been measured. Mark unmeasured things `TBD (to be measured)`. Do not claim novelty beyond combining these layers. At least one existing MCP scanner offers hash pinning. Say so in related work. The team should do a short literature check.
5. **Crypto hygiene.** Use `cryptography` only. No home-made primitives. Constant-time comparison for hashes and signatures. Domain-separate every hash and signature context (leaf `0x00`, node `0x01`, manifest prefix `toolseal-manifest-v1\x00`).
6. **Verify, do not recall.** Check the installed `mcp` SDK and other library APIs against real source or docs before using them. `mcp` 2.x differs from 1.x.
7. **Code style** as in Conventions above.
8. **Git.** Small commits with clear messages. Feature branches per workstream (`a/`, `b/`, `c/`, `d/`, `e/`). No force-push to `main`. Do not add Co-Authored-By lines or any AI attribution to commits or PRs.
9. **Docs style.** Plain and human. No filler, hype or emoji.

## Definition of done for a module

1. Code written.
2. Tests pass (`make test`), including a failing-case test for security checks.
3. `make lint` is clean.
4. A short section in `docs/ARCHITECTURE.md`.
5. A demo or example if the module is user-facing.

## Key design points

- Message signed: `b"toolseal-manifest-v1\x00" + canonical_manifest_bytes`.
- The gateway forwards only the canonical tool (four fields), never the upstream original. Other fields are dropped. Known ones are logged; the `mcp` SDK discards unknown ones before the gateway sees them.
- Split view is detected by comparing signed tree heads with the monitor, not by proofs alone.
- Detector result: `{verdict: allow|block|review, score, reasons[], field, matched_text}`.
- LLM judge: strict JSON, parse failure means `review`, runs at registration time only.
- Pin store: SQLite with root, leaf hashes, version counter. Lower version is a rollback.
- `notifications/tools/list_changed` is passed on to the agent. Every list and call re-fetches and re-verifies, so the agent never sees an unchecked change.
