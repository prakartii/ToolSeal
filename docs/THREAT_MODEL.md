# Threat model

Status: design. Only the canonical form (layer 1), manifest signatures (layer 2) and pinning (layer 3) have code and unit tests. The rug pull has been tested end to end with a demo server. No other attack has.

## Key point

A digital signature proves who published a tool. It does not prove the tool is safe. A malicious publisher can sign a poisoned description. This is why ToolSeal stacks several layers and does not rely on signatures alone.

## Attacker model

Attackers we consider:

- **Malicious publisher.** Owns a real MCP server and signs whatever they like.
- **Compromised publisher.** A good server whose key or code was taken over, later changing tool descriptions.
- **Network attacker.** Can read and rewrite traffic between gateway and an HTTP upstream.
- **Equivocating log operator or server.** Shows different histories or tool lists to different parties.

Assumed trusted: the gateway host and its OS, the local keystore, the user who approves tools, the Python and `cryptography` libraries.

Out of scope: a compromised gateway host, malware on the user's machine, attacks on the model itself, side channels, denial of service.

## Attacks and layers

| Attack | Main layers | What happens |
|---|---|---|
| Tool poisoning | 6 detection, 5 attestation, 7 runtime | Hidden instructions in text or schema are flagged, or exfiltration is blocked at call time. |
| Rug pull | 3 pinning, 4 log, 1 canonical | A change to any forwarded field changes the leaf hash and root. Blocked with a field diff. Fields outside the hash are never forwarded. `list_changed` forces re-verification. |
| Tool shadowing | 6 detection, 3 pinning | Cross-tool references in descriptions are flagged. Changes are pinned. |
| Man-in-the-middle | 2 signatures, 9 transport | Rewritten `tools/list` fails signature check. mTLS or cert pinning stops it earlier. |
| Split view | 4 log, 3 pinning | A dishonest log can sign a different tree head for each victim, and each view passes its own proofs. The gateway compares its head with a fresh one from the monitor. It blocks if the monitor is behind, if the heads conflict, or if no consistency proof leads from its head to the monitor's. |
| "Signed but malicious" | 5 attestation, 6 detection | Needs a valid scanner attestation as well as a publisher signature. |
| Rollback to old version | 3 pinning | Monotonic version counter. |
| Log tampering | 8 audit | Hash chain breaks. |

## What each layer does NOT protect against

1. **Canonical manifest.** Does not judge content. A clean-looking but evil description hashes fine. Covers only the four forwarded fields. Safety here depends on the gateway forwarding exactly what it hashed.
2. **Signatures.** Do not prove safety. A stolen or malicious publisher key signs bad tools. Revocation only helps after someone notices.
3. **Pinning.** Pins whatever the user approved. If the user approved a poisoned tool, it stays pinned. Does not stop a server that behaves badly with an unchanged description.
4. **Transparency log.** Only detects equivocation if at least two independent parties compare tree heads. Proofs checked by one client alone do not detect it. One log with one monitor gives little: if the log shows the monitor and the gateway the same false view, or controls the monitor, the check passes. If a clean and a poisoned manifest are both in the same log, the heads agree, and someone must read the entries to notice. It shows misbehavior after the fact, it does not prevent it.
5. **Scanner attestation.** Only as good as the scanner. Same limits as detection.
6. **Detection.** Rules miss paraphrases and new languages. A small classifier can be evaded. The LLM judge can be fooled by the text it reads (it is itself prompt-injectable) and gives different answers across runs. Detection is incomplete by design. We will measure how often it fails (see `EVAL_PLAN.md`).
7. **Runtime checks.** Allowlists need good configuration. Entropy checks have false positives and false negatives. A secret can be encoded or split to slip past pattern checks. Output scanning cannot catch every indirect injection.
8. **Audit log.** Proves what was recorded. Cannot prove the gateway recorded everything if the gateway host is compromised.
9. **Transport security.** Protects the link only, not the server itself.

## Honest limitations

- Everything in the table is a design goal until measured.
- The gateway host is trusted. Anyone who controls it controls the keystore, pins and logs.
- The log is only as good as the number of independent monitors.
- At least one existing MCP scanner already offers hash pinning. Our contribution, if any, is combining these layers and measuring them. Do not claim more. A literature check is a team task.
- Tool descriptions are not the only injection path. Tool outputs, resources and prompts are other paths. We cover outputs only through the optional output scan.
