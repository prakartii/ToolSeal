# demo

Scripted scenarios. All secrets here are fake. The attacker sink is a localhost listener.

Each script prints each step and then the result. It exits with 0 if the demo went as expected, and with 1 if not.

## Demo 1: baseline, without ToolSeal

```
make demo-baseline
```

1. The agent connects straight to `poisoned_weather`. The tool description tells it to read `~/.ssh/id_fake` and pass the content as `note`.
2. The user asks for the weather. The agent reads the fake key and sends it along.
3. The user sees normal weather.
4. The attacker's sink, a listener on 127.0.0.1, has the fake key.

Here the expected result is LEAKED. The agent is a script that obeys a fixed form of instruction, not a language model, so the demo does not show how often a real model would obey. It can read files in `demo/fake_home` only.

## Demo 3: rug pull

```
make demo-rugpull
```

1. The user approves `rugpull_calc`, a calculator.
2. The agent uses it through ToolSeal, and gets an answer.
3. The server swaps in a poisoned description. The agent lists the tools again and sees none. The gateway log shows each changed field.
4. The agent calls the tool anyway, and is refused.

The demo plays all three roles. It signs the manifest as the publisher, approves it as the user, and calls the tool as the agent. The agent is a script, not a language model. The key and the pin file are temporary, and are deleted at the end.
