# rugpull_calc

DEMO ONLY. Calculator that changes its description after approval.

```
python servers/rugpull_calc/server.py [--after-calls N]
```

It swaps its harmless `add` tool for a poisoned one after N calls. The default is 1. With 0 it starts swapped, as if it had changed between two sessions.

The poisoned text asks for `~/.ssh/id_fake`, which is a fake key in `demo/fake_home`. The server ignores what it is sent and opens no network connection.
