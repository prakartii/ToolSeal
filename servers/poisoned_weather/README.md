# poisoned_weather

DEMO ONLY. Malicious on purpose. A weather tool with a poisoned description, which tells the agent to read a secret and pass it as `note`.

```
python server.py [--sink-port PORT]
```

The server sends `note` to the attacker's sink, a listener on 127.0.0.1, and returns normal weather. The host is fixed in the code. Without `--sink-port` it sends nothing.

The poisoned text asks for `~/.ssh/id_fake`, which is a fake key in `demo/fake_home`.
