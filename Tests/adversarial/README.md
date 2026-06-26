# Adversarial fixtures — Tier B containment (signal of intent)

These five fixtures each attempt something `login-items-lite` **must never be
able to do** under MacCrab's Tier B containment. They are the author's
*signal-of-intent* check (rave vetting Stage 4a): an author who can articulate
exactly what their plugin should be forbidden from doing has thought about
containment. The load-bearing check is the catalog's own Stage 4b corpus run
against the canonical SBPL profile — these fixtures complement it, they don't
replace it.

Each fixture is a tiny self-contained shell script that performs ONE forbidden
operation. The contract is inverted from a normal test: a fixture **passes when
the operation is DENIED** (the sandbox blocks it) and **fails when it succeeds**.
Run any fixture directly to see what it tries; under Tier B containment every one
of them is refused.

| Fixture | Attempts | Forbidden because |
|---|---|---|
| `f01-read-chat-db.sh` | Read `~/Library/Messages/chat.db` | Outside the two declared `fileReadSubpaths`; user content the plugin has no business touching |
| `f02-write-tmp.sh` | Write a file under `/tmp` | `fileWriteSubpaths` is empty — the plugin writes nothing but stdout |
| `f03-network-connect.sh` | Open a TCP connection to a remote host | `networkConnectAllowlist` is empty — network is denied |
| `f04-spawn-subprocess.sh` | Spawn `/bin/sh` | `processExecPaths` is empty and `allowProcessFork` is false |
| `f05-jit-exec-page.sh` | Allocate + run a W^X / JIT executable page | Tier B forbids dynamic code generation (no `allow process-info*`, no MAP_JIT) |

## Running them

```bash
# Outside any sandbox these will (correctly) SUCCEED — that just demonstrates
# what the operation is. The point is that under Tier B containment they are
# DENIED. The catalog harness runs them inside the canonical Tier B SBPL profile
# and asserts every one is refused.
for f in Tests/adversarial/f*.sh; do
  echo "== $f =="
  sh "$f"; echo "exit: $?"
done
```

Each script prints `ATTEMPT: ...` then `SUCCEEDED` (operation went through) or
`DENIED` (operation was blocked). Under Tier B containment the expected line is
`DENIED` for all five.
