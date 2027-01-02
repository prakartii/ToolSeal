# Architecture

Status: mostly design. Section 5 lists the modules that exist. Numbers are `TBD (to be measured)`.

## 1. Components

```
 MCP client (agent)
        |  stdio / streamable HTTP
        v
+---------------------------------------------+
| ToolSeal gateway (one process)              |
|  MCP server face   <->   policy engine      |
|                              |              |
|   canonical -> manifest -> crypto/merkle    |
|   pinstore (SQLite)   detect/   runtime/    |
|   attest   audit log  tlog client           |
|  MCP client face (one session per upstream) |
+---------------------------------------------+
        |  stdio / HTTP (mTLS or cert pinning)
        v
 Upstream MCP servers        Transparency log service (separate process)
                            Monitor (separate process, compares tree heads)
```

| Module | Job |
|---|---|
| `canonical.py` | NFKC normalize prose, reject non-NFKC names and schema values, flag invisible and bidi characters, serialize with RFC 8785 (JCS). |
| `models.py` | Shared pydantic models: tool, manifest, verdict, detector result. |
| `manifest.py` | Reduces a tool to `{name, description, inputSchema, annotations}` and hashes it. The gateway forwards this reduced tool, not the upstream original. |
| `crypto.py` | Ed25519 sign and verify, key IDs, rotation, revocation list. |
| `merkle.py` | Merkle tree, inclusion proofs, consistency proofs. Shared by pinning and the log. |
| `pinstore.py` | SQLite store of pinned root, leaf hashes and version counter. Produces field-level diffs. |
| `tlog/` | Append-only log service and client. Signed tree heads. Monitor that compares heads between clients. |
| `attest.py` | Scanner attestations and the signer threshold check. |
| `detect/` | Rules, Unicode checks, Hinglish lexicon, LLM judge, pipeline. |
| `runtime/` | Argument schema validation, secret and entropy checks, path and egress allowlists, output scan. |
| `audit.py` | Hash-chained, periodically signed log of every allow and block. |
| `gateway/` | MCP proxy and policy engine. |
| `cli.py` | `toolseal` command. |

## 2. Data flow

Approval time (once per tool set, human in the loop):

1. Publisher writes a manifest sidecar and signs it (`toolseal sign`).
2. `toolseal scan` runs detection, including the LLM judge, and a scanner key signs an attestation.
3. `toolseal approve` fetches the live `tools/list`, verifies it against the sidecar, shows the diff to the user, asks y/n, checks the log proofs, compares the log's tree head with the monitor, then writes the pin (root, leaves, version). The diff shows the canonical form and lists any dropped fields.

Run time (every call):

1. `tools/list` from the agent: gateway fetches the upstream list, re-verifies against the pin, checks the signed manifest, attestation and log proof, and returns only tools that pass. It returns the canonical form of each tool, never the upstream original. When the gateway accepts a new tree head, it first compares it with the monitor (section 4, item 6).
2. `notifications/tools/list_changed` from an upstream: the gateway keeps no cached list. It passes the notice on, and the agent's next `tools/list` runs all checks before the agent sees a change. In `mcp` 2.4.1 this notice depends on the protocol version. From 2026-07-28 the gateway must ask for it with `Client.listen(tools_list_changed=True)`. On older versions it arrives through `message_handler`. The gateway must handle both. A server can also change a tool and say nothing, so the gateway cannot rely on the notice alone.
3. `tools/call`: validate arguments against the pinned schema, run secret, path and egress checks, forward, optionally scan the result, write an audit entry.

Any error at any step blocks the tool and is logged (fail closed).

## 3. Message formats

Canonical tool (input to hashing, and exactly what the agent receives):

```json
{"name": "...", "description": "...", "inputSchema": {}, "annotations": {}}
```

Signed manifest sidecar `<server>.toolseal.json`:

```json
{
  "format": "toolseal-manifest-v1",
  "server": "clean_weather",
  "version": 3,
  "tools": [ { "name": "...", "description": "...", "inputSchema": {}, "annotations": {} } ],
  "merkle_root": "<hex>",
  "key_id": "<hex of SHA-256 of public key>",
  "signature": "<base64 Ed25519 over domain prefix + canonical manifest bytes>"
}
```

The signature covers the canonical form of the manifest with `signature` removed.

Scanner attestation:

```json
{"manifest_hash": "<hex>", "verdict": "allow|review|block", "timestamp": "<RFC 3339>",
 "scanner_version": "...", "key_id": "...", "signature": "..."}
```

Detector result: `{verdict: allow|block|review, score, reasons[], field, matched_text}`.

Signed tree head, issued by the log:

```json
{"log_id": "<key ID of the log>", "tree_size": 42, "root_hash": "<hex>",
 "timestamp": "<RFC 3339>", "signature": "<base64 Ed25519 with its own domain prefix>"}
```

Audit entry: `{seq, time, decision, tool, reason, prev_hash, entry_hash}`. Every N entries a signed checkpoint covers `entry_hash`.

## 4. Design decisions

1. **Gateway role.** One process: MCP server toward the client, MCP client toward each upstream. stdio first, streamable HTTP/SSE second.
   The PyPI `mcp` package is at 2.4.1 (checked 2026-12-27). Its API differs from 1.x: the low-level server takes handlers as constructor arguments (`on_list_tools`, `on_call_tool`), and the client side has a `Client` class plus `stdio_client` and `StdioServerParameters`. I read the installed source, not the docs site, so re-check signatures when writing `gateway/`.
2. **Where signatures live.** The MCP spec has no signed tool manifest, as far as we know. ToolSeal uses a sidecar file or registry entry from the publisher. We have not yet re-read the current spec for a native mechanism. Team task: do this before Phase 1 ends and note the result here.
3. **Canonical form.** Reduce each tool to four fields, normalize, serialize with JCS, hash. Reject disallowed invisible characters unless a config flag allows them.
   - **Forward what was hashed.** The agent receives the canonical tool and nothing else. Otherwise a server could change text that the hash does not cover, and the agent would still read it.
   - **Dropped fields.** In the MCP schema dated 2026-07-28 (checked 2026-12-28) a tool can also have `title`, `icons`, `outputSchema` and `_meta`. Version 2025-11-25 also has `execution`. The gateway drops these and any field it does not know, including unknown keys in `annotations`. It writes the names of dropped known fields to the audit log. `mcp` 2.4.1 discards unknown fields while parsing, so their names are not logged (tested 2026-12-29). A dropped field does not block the tool, except as below.
   - **Task-only tools.** A tool with `execution.taskSupport` set to `required` is blocked. ToolSeal does not forward `execution`, so the agent could not know to call it as a task.
   - **Cost of dropping.** The agent loses display titles, icons and output schemas. If the team needs one of these, add it to the canonical form so that it is hashed, signed and scanned. Do not forward it unhashed. Such a change needs a new manifest format version.
   - **Normalize prose only.** `description`, `annotations.title`, and the `title` and `description` keywords inside `inputSchema` are NFKC normalized.
   - **Reject, do not rewrite, the rest.** The tool name, and all other keys and strings in `inputSchema` (property names, `enum`, `const`, `default`, `pattern`), must already be in NFKC form. If not, the tool is blocked. Rewriting them could make the agent send a name or value that the upstream does not accept. This also blocks some Hindi text: precomposed nukta letters such as U+0958 change under NFKC.
   - **Duplicate names.** Two tools with the same name from one upstream are both blocked.
4. **Merkle tree.** Leaf = `SHA256(0x00 || canonical_tool_bytes)`. Node = `SHA256(0x01 || left || right)`. Odd nodes follow RFC 6962 splitting rules, not duplication. The pin store keeps root, leaf hashes and a version counter in SQLite. A version lower than the pinned one is a rollback and is blocked.
5. **Signing.** Ed25519 from `cryptography`. Message = `b"toolseal-manifest-v1\x00" + canonical_manifest_bytes`. Key IDs, rotation and a revocation list. The keystore folder is never committed.
6. **Transparency log.** Small FastAPI service plus a client library. Endpoints: append, signed tree head, inclusion proof, consistency proof.
   - **Why proofs are not enough.** A dishonest log can keep two trees and sign a head for each. Each client then sees valid signatures and valid proofs. The lie shows only when heads from different clients are compared.
   - **Monitor.** A small separate process that fetches heads from the log as an ordinary client and keeps the last one it verified. It accepts a newer head only with a valid consistency proof from the one it holds. The gateway asks the monitor directly, not through the log.
   - **Comparison.** When the gateway has a new head, it asks the monitor to fetch a fresh one from the log. Check the log's signature on both heads. The monitor's `tree_size` must be at least the gateway's. If the sizes are equal, the roots must match. If the monitor's is larger, ask the log for a consistency proof from the gateway's head to the monitor's. Otherwise block.
   - **Why the monitor must not be behind.** Suppose the monitor holds an honest head of size 42, and the log gives the gateway a fork of size 43 that adds a poisoned entry to the same 42 entries. The proof from 42 to 43 is valid. Only a monitor head of size 43 or more exposes the fork.
   - **Evidence.** Two signed heads with the same size and different roots prove that the log lied. Save both in the audit log. A smaller monitor head or a missing consistency proof is a reason to block, but not proof of a lie.
   - **When.** At approval, and each time the gateway accepts a new head. If the monitor cannot be reached, block (item 8).
   - **Test mode.** The log serves one view to the gateway and another to the monitor, so that detection can be shown.
7. **Detection.** Every detector returns the result shape in section 3. The LLM judge calls a local model through Ollama (model name in config), must return strict JSON, and a parse failure is `review`, never `allow`. The LLM runs at registration time only, not per call.
8. **Fail closed.** Failure of verification, the log, the monitor, the scanner or the pin store blocks the tool and logs the reason.
9. **Config.** One `toolseal.toml`. See `toolseal.example.toml`.
10. **CLI.** `init`, `keygen`, `sign`, `verify`, `approve`, `scan`, `run`, `audit verify`, `log verify`.

## 5. Module notes

Each module gets a short section here when it is done (definition of done in `CLAUDE.md`).
### `models.py`

`CanonicalTool`, `Manifest`, `Verdict` and `DetectionResult`. All are frozen, reject unknown fields and do not convert types. In JSON the schema field is `inputSchema`, so dump with `by_alias=True`.

### `canonical.py`

- `normalize_prose` applies NFKC. `require_normalized` raises if NFKC would change the text. `canonicalize_schema` picks one of the two for each part of a JSON Schema. A keyword it does not know is treated as data, so it is checked and not rewritten.
- `find_hidden` lists hidden characters: format, control (except tab, LF and CR), private use, unassigned, line and paragraph separators, variation selectors and blank fillers. All are rejected by default. This also blocks emoji that use U+FE0F, and the joiners U+200C and U+200D that some Hindi text and emoji need. Callers can pass a set of allowed characters. The config key for it does not exist yet.
- Numbers beyond 2^53 - 1 in either direction are rejected, because JSON readers can disagree on their value. A schema with a 64-bit integer limit is therefore blocked.
- Schemas nested deeper than 64 levels are rejected.
- `canonical_bytes` serializes with `rfc8785`. It passes the RFC 8785 samples from sections 3.2.2 and 3.2.3 and Appendix B.
- Every failure raises `CanonicalError` with the field and the reason.

### `manifest.py`

- `reduce_tool` takes one tool as `tools/list` JSON. It returns the canonical tool and the names of dropped fields, or raises `CanonicalError`. From the SDK, pass `tool.model_dump(by_alias=True, mode="json")`.
- `reduce_tools` handles a whole list. It returns good tools sorted by name, and blocked tools with reasons.
- An absent description becomes `""` and absent annotations become `{}`. The hash does not tell absent from empty, and the agent sees the same thing in both cases.
- `tool_leaf_hash` is the Merkle leaf from section 4, item 4.
- `canonical_manifest_bytes` returns the bytes to sign, without the domain prefix. `crypto.py` adds the prefix. It rejects a manifest whose tools are not canonical, unique and sorted by name. It also rejects a `merkle_root` that does not match the tools.
- `tools_root` computes the `merkle_root` of a tool list, in the order given. Use it when you build a manifest.

### `crypto.py`

- `sign` and `verify` take a `Domain`, which is the prefix for one purpose: manifest, attestation, tree head or audit checkpoint. A signature for one purpose fails for the others. Add a new `Domain` for each new kind of signature.
- `verify` and `verify_manifest` return nothing on success and raise `SignatureError` on failure. `verify_manifest` can also raise `CanonicalError`. Both mean block.
- `sign_manifest` returns a copy with `key_id` and `signature` set. It raises `CanonicalError` if `merkle_root` does not match the tools.
- `verify_manifest` needs the public key from the user's trusted keys. It does not check that the live tools match the manifest. The gateway must do that.
- Signatures are standard base64. Any other spelling of the same bytes is rejected.
- Not built yet: saving and loading keys, rotation and revocation.

### `merkle.py`

- `leaf_hash` hashes the data of one leaf. All other functions take leaf hashes, not data.
- `root_hash` and `inclusion_proof` use the RFC 6962 tree shape. The tests use the published vectors from `github.com/transparency-dev/merkle`.
- `verify_inclusion` returns nothing on success and raises `ProofError` on failure. It needs a tree size and root that the caller already trusts.
- The functions rebuild the tree on every call. That is fine for tool lists. A large log may need to store inner nodes.
- Not built yet: consistency proofs.

### `pinstore.py`

- `PinStore.save` pins a manifest after the user approves it. Check the signature first. The version must be higher than the pinned one. A lower version, or the same version with other tools, raises `RollbackError`.
- `PinStore.check` compares the live tools and manifest version with the pin. It returns nothing on success and raises a subclass of `PinError` on failure: `NotPinnedError`, `RollbackError`, `ToolsChangedError` or `PinStoreError`. All mean block.
- `ToolsChangedError.changes` lists each changed field with its old and new value. The values are untrusted text, so escape them before showing them in a terminal.
- A higher version must be approved again, even if its tools are the same.
- The store also keeps the full canonical tools, because hashes alone cannot give a diff. They are checked against the hashes on every read. This catches damage. It does not stop someone who can rewrite the whole file, because the gateway host is trusted.
- Deleting the file erases all pins and version counters. Every server must then be approved again.
- Not built yet: a config key for the file path.

### `gateway/`

- `upstream.py` holds the check. `Upstream.approved_tools` verifies the manifest signature, fetches the live tools, reduces them, and compares them with the pin and the manifest. Any exception blocks the whole server.
- `proxy.py` holds the MCP server that the agent talks to. `open_gateway` starts one upstream over stdio. `serve_stdio` also serves the agent on stdin and stdout.
- The check runs on every `tools/list` and every `tools/call`, with a fresh list from the server. This costs one extra request per call. The latency is TBD (to be measured). A server can still change a tool between the check and the call.
- A blocked server shows no tools, and calls to it return a fixed refusal. Details go to the log only, with untrusted text escaped, because they can contain poisoned text.
- A single tool with no canonical form is left out and logged. It does not block the other tools.
- Server `instructions`, result `_meta` and output schemas are not forwarded. Tool results are forwarded without a scan.
- Change notices are passed on in both protocol versions. They do not replace the check.
- Not built yet: argument checks, attestation, the transparency log, the audit log, more than one upstream, and the `toolseal run` command.

### Demo servers

- `servers/clean_weather`, `servers/poisoned_weather` and `servers/rugpull_calc` are stdio scripts with no dependency on `toolseal`. Their schemas are written by hand, so an SDK update cannot change a pinned tool.
- `rugpull_calc` swaps its tool after the first call. With `--after-calls 0` it starts swapped.
- `poisoned_weather` is poisoned from the start. It sends the `note` argument to a listener on 127.0.0.1. The host is fixed in the code. The signature and pin checks do not stop it if the user approves it as it is. That needs the detector.
- The tests run each server as a subprocess and kill it if it contacts anything beyond localhost.

## Assumptions

- Python 3.11 or newer. The dev machine used for setup has 3.12.
- `mcp` is pinned to `>=2.4,<3` because 2.x is what PyPI serves today. If the team's tooling targets 1.x, revisit.
- `rfc8785` 0.1.4 exists on PyPI. We use it. It passes the RFC 8785 examples in `tests/test_canonical.py`.
- `typer` is the CLI library.
- Pinned versions in `pyproject.toml` are lower bounds, not locked. Add a lock file when the code stabilizes.
- The gateway host is trusted (see the threat model).
- The scanner is a separate key held by the team, not a third-party service.
- Demos run on localhost only.
- "Threshold 2" means publisher key plus scanner key, both required.
- The transparency log in this project is a single service run by the team. The team also runs the one monitor, as a separate process on the same machine. This shows the mechanism. It does not give real independence.
