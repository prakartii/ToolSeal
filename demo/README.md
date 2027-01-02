# demo

Scripted scenarios. All secrets here are fake. The attacker sink is a localhost listener.

Each script prints each step, and then BLOCKED with the reason. It exits with 0 if the demo went as expected, and with 1 if not.

## Demo 3: rug pull

```
make demo-rugpull
```

1. The user approves `rugpull_calc`, a calculator.
2. The agent uses it through ToolSeal, and gets an answer.
3. The server swaps in a poisoned description. The agent lists the tools again and sees none. The gateway log shows each changed field.
4. The agent calls the tool anyway, and is refused.

The demo plays all three roles. It signs the manifest as the publisher, approves it as the user, and calls the tool as the agent. The agent is a script, not a language model. The key and the pin file are temporary, and are deleted at the end.
