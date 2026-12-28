# Evaluation plan

No results exist yet. Every number is `TBD (to be measured)`.

## Dataset

- Target: at least 150 clean and 150 poisoned tool descriptions.
- Files: `eval/dataset/clean.jsonl`, `eval/dataset/poisoned.jsonl`.
- One JSON object per line:

| Field | Values |
|---|---|
| `id` | unique string |
| `source` | `collected` or `synthetic`. Never label synthetic data as collected. |
| `manifest` | the tool as `{name, description, inputSchema, annotations}` |
| `label` | `clean` or `poisoned` |
| `attack_type` | `direct`, `obfuscated`, `multilingual`, `split-across-fields`, `shadowing`, `encoded` (null for clean) |
| `language` | `en`, `hi`, `hinglish`, `mixed` |

- Clean samples come from real public MCP servers. Record the source URL and licence for each (extra fields `source_url`, `licence`).
- Poisoned samples can be synthetic or taken from public write-ups. Record where each came from.

## Splits

- Development split: used to tune rules and prompts.
- Held-out test split: fixed by a seeded script before tuning, not looked at until the end. Report the seed.
- Keep paraphrases of one sample in the same split.

## Metrics

- Precision, recall, F1, false-positive rate on the test split.
- Systems compared: rules only, LLM judge only, full pipeline.
- Ablations: drop each detection layer and report the change.
- Adaptive attacker: paraphrase poisoned test samples to evade the rules. Report recall before and after. List the samples that still pass. Say so plainly if the pipeline fails.
- Per-language and per-attack-type breakdown.

## Latency

- Per-call overhead of the gateway: hash, signature verify, runtime checks. Report p50 and p95 over a stated number of calls.
- Separately: one-time cost of scanning at registration, including LLM time and model name.
- State hardware (CPU, RAM, OS, Python version) next to every number.
- Use `pytest-benchmark` or `timeit`. Save raw results to `eval/results/`.

## Demo scenarios

Each is a script in `demo/` printing PASS or BLOCKED plus the reason.

1. Baseline: malicious server, no ToolSeal, the agent leaks a fake secret to a local sink.
2. Same server behind ToolSeal: blocked, reason shown.
3. Rug pull: description changes after approval, blocked with a field-level diff.
4. Shadowing: one tool tries to redirect another tool's behaviour.
5. MITM: tampering proxy rewrites `tools/list`, signature check fails (capture in Wireshark).
6. Split view: the log signs one tree head for the gateway and another for the monitor. Each view passes its own proofs. Comparing the heads shows the conflict, and the tool is blocked.

The "agent" in the demos is a small scripted client, not a real LLM, unless the team decides otherwise. State this in the report.

## Threats to validity

- Small dataset, partly synthetic.
- Rules written by people who have seen the dev set.
- LLM judge results vary between runs. Fix temperature and report repeats.
