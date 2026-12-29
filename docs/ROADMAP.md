# Roadmap

Dates and owners are `TBD`. Each task has an acceptance check. Phase tags: P0 setup, P1 MVP, P2 core, P3 evaluation, P4 stretch.

## Phases

| Phase | Goal | Must have |
|---|---|---|
| 0 Setup | Shared base | Scaffold, `make test`, config, shared data models |
| 1 MVP | Demo works end to end on stdio | Canonicalize, sign, verify, Merkle pin with diff, stdio gateway, rules detector, argument checker, poisoned and rug-pull servers, "attack vs blocked" demo |
| 2 Core | Full layer set | Transparency log with proofs, audit log, attestation, LLM judge, Hinglish, HTTP/SSE, MITM demo |
| 3 Evaluation | Measured claims | Datasets, metrics, ablations, latency, report |
| 4 Stretch | Only if time allows | Signed capability tokens per call, taint tracking between tools, mutual TLS, ProVerif or Tamarin model |

## A. Crypto core (owner TBD)

| Task | Phase | Acceptance check |
|---|---|---|
| Shared models for tool, manifest, verdict (pydantic) | P0 | Models import; round-trip JSON test passes |
| `canonical.py`: NFKC, invisible and bidi flagging, JCS | P1 | Passes RFC 8785 example vectors; flags zero-width and bidi test strings; non-NFKC tool name, property name or `enum` value (including U+0958) is blocked |
| `manifest.py`: reduce tool to 4 fields, hash | P1 | Same tool with reordered keys gives the same hash; extra fields are removed and their names reported |
| `crypto.py`: Ed25519 sign and verify with domain prefix | P1 | Valid signature verifies; flipped byte fails; wrong prefix fails |
| Keystore, key IDs, rotation, revocation | P2 | Revoked key fails verification |
| `merkle.py`: tree and inclusion proofs | P1 | Matches RFC 6962 style test vectors; wrong leaf fails |
| `merkle.py`: consistency proofs | P2 | Proof verifies for valid growth; fails for rewritten history |
| `pinstore.py`: SQLite pins, version counter, diff | P1 | Changed description gives a field-level diff; lower version is rejected |

## B. Transparency and audit (owner TBD)

| Task | Phase | Acceptance check |
|---|---|---|
| Log service: append, tree head, proofs (FastAPI) | P2 | Append then fetch inclusion proof that verifies |
| Signed tree heads | P2 | Tampered head fails signature check |
| Log client library | P2 | Client rejects bad proof and unsigned head |
| Monitor and tree head comparison | P2 | Same size with different roots is blocked and both heads are saved; an older gateway head passes with a consistency proof to the monitor's; a monitor head smaller than the gateway's blocks, including a forked gateway head one entry ahead; unreachable monitor blocks |
| Split-view test mode | P2 | Demo 6: each view passes its own proofs, then the head comparison blocks |
| `audit.py`: hash chain | P2 | `audit verify` passes on clean log; fails if one entry is edited |
| Periodic signed checkpoints | P2 | Truncating the log tail is detected at next checkpoint |

## C. Gateway and network (owner TBD)

| Task | Phase | Acceptance check |
|---|---|---|
| Re-read installed `mcp` SDK, write short notes | P0 | Notes list real class and function names used |
| Stdio proxy: client face and upstream face | P1 | Passes `tools/list` and `tools/call` through to a clean server |
| Forward only the canonical tool | P1 | Upstream adds poisoned `title`, `outputSchema` and `_meta`; none reaches the agent, and the dropped field names are logged; a tool with `execution.taskSupport` of `required` is blocked |
| Policy engine, fail-closed | P1 | Forced error in any check blocks the tool and logs why |
| `list_changed` handling | P1 | Upstream change triggers re-fetch and re-verify before the agent sees it |
| CLI: init, keygen, sign, verify, approve, scan, run | P1 | Each command has a test; `approve` shows diff and asks y/n |
| CLI: audit verify, log verify | P2 | Both return nonzero on failure |
| HTTP/SSE transport | P2 | Same tests pass over HTTP on localhost |
| MITM tampering proxy | P2 | Rewrites `tools/list`; gateway blocks it |
| mTLS or certificate pinning | P2 | Wrong certificate refuses connection |
| Wireshark demo notes | P2 | Notes with capture steps exist; capture shows the rewritten payload |

## D. Detection and data (owner TBD)

| Task | Phase | Acceptance check |
|---|---|---|
| `detect/unicode.py` | P1 | Flags invisible, bidi, homoglyph test set |
| `detect/rules.py`: English rules over all fields | P1 | Flags the poisoned demo tools; each result has field and matched text |
| Hindi and Hinglish lexicon | P2 | Dev-set recall for hi and hinglish reported (TBD) |
| Base64 and encoded payload detection | P2 | Flags a base64 instruction in a default value |
| `detect/llm.py`: Ollama judge, strict JSON | P2 | Garbage model output gives `review` |
| `detect/pipeline.py`: rules, optional classifier, LLM on ambiguous | P2 | LLM called only for ambiguous scores (counted in test) |
| `attest.py`: sign attestation, threshold check | P2 | One signer fails, two valid signers pass |
| Build clean dataset (>= 150) | P3 | Each sample has source URL and licence |
| Build poisoned dataset (>= 150) | P3 | Each sample labelled synthetic or collected correctly |

## E. Runtime, demos and evaluation (owner TBD)

| Task | Phase | Acceptance check |
|---|---|---|
| `runtime/args.py`: JSON-schema validation | P1 | Extra or wrong-type argument is blocked |
| `runtime/secrets.py`: patterns and entropy | P1 | Fake key in an argument is blocked; normal text passes |
| `runtime/egress.py` and path allowlist | P1 | Off-list host or path blocked |
| `runtime/output_scan.py` | P2 | Injection phrase in a result is flagged |
| Demo servers (4) with demo-only comments | P1 | Each starts on stdio; none opens a non-localhost connection |
| Demo scripts 1 to 6 | P1/P2 | Each prints PASS or BLOCKED and the reason |
| `eval/run_detection.py` | P3 | Writes metrics JSON to `eval/results/` |
| Ablations and adaptive-attacker test | P3 | Report lists samples that still got through |
| `eval/bench_latency.py` | P3 | p50 and p95 saved with hardware description |
| Report figures | P3 | Figures regenerate from saved results |
