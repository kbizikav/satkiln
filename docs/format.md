# The `*.kiln.toml` format

One file describes one lock (a spending condition: a descriptor or a raw script) and its tests:

- `[[spend]]`: one attempt to unlock the lock, with the expected result.
- `[[never]]`: a spend that must be impossible.

## The lock

Define the lock with either a descriptor or a raw script.

### Descriptor

Set `descriptor`, using `@name` in place of keys and hashes:

```toml
descriptor = "wsh(andor(pk(@bob),sha256(@secret),and_v(v:pk(@alice),after(1200000))))"

[[spend]]
name = "bob claims"
sign = ["bob"]
preimages = ["secret"]
expect = "ok"
```

### Raw script

Set `script` (assembly, or `0x` followed by hex) and `wrap`:

- `wrap` values: `bare`, `sh`, `wsh`, `sh-wsh`, or `tr` (a single leaf under `@nums`).
- In raw scripts, names always stand for test values. For other networks, write the real key or hash as `<hex>`.

```toml
script = "SHA256 @sha256:secret EQUALVERIFY @bob CHECKSIG"
wrap = "wsh"

[[spend]]
name = "bob claims"
witness = ["<sig:bob>", "<preimage:secret>"]
expect = "ok"
```

### Placeholders and script syntax

- `@name`: a key derived from `name`. Everyone gets the same key, so tests are reproducible and the keys are worthless as secrets.
- `@nums`: the BIP341 point that nobody can sign for.
- Hash placeholders in a descriptor: `sha256(@name)` and the other hash fragments use the hash of a preimage derived from `name`.
- Hash placeholders in a script: `@sha256:name`, `@hash256:name`, `@ripemd160:name`, or `@hash160:name`.
- Opcodes may omit `OP_`. Decimal numbers are pushed as numbers, and `<hex>` as bytes.
- A whole script can be `0x` followed by hex.
- `CODESEPARATOR` is not supported.

### Other top-level keys

| Key | Default | Meaning |
|---|---|---|
| `amount` | `100000000` | Value of the coins in sats. |
| `[keys.regtest]`, `[keys.signet]`, `[keys.testnet4]`, `[keys.mainnet]` | - | Real public key or hash for each name on that network. Without `[keys.regtest]`, regtest uses the test keys. Only used by `fund`, `spend` and `utxo` (alias `balance`). |

Rules for `[keys.<network>]` values:

- Keys: a full public key in hex (starting with `02` or `03`), or an extended key with the path of one key such as `/0/5`. Both may have an origin.
- Preimages: must have 32 bytes. Each kind of hash needs its own name.

## `[[spend]]`

One attempt to spend and its expected result. `satkiln spend FILE NAME` uses the `[[spend]]` called `NAME`.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique in the file. |
| `expect` | required | `ok`, or the failure reason using Bitcoin Core's name. |
| `sign` | - | Keys that sign. |
| `forge` | - | Keys whose signature is attempted with a wrong private key. |
| `preimages` | - | Names of known preimages. |
| `leaf` | cheapest way that works | Taproot leaf to use, written as in the descriptor. |
| `sequence` | `0xfffffffd` | `nSequence` value (`144` means 144 blocks). |
| `locktime` | `0` | `nLockTime` value. |
| `witness` | - | Exact witness items instead of `sign`, `forge` and `preimages`. The script itself is added for you. |
| `policy` | `ok` | With `--policy`: `ok`, or part of the node's reject reason. |
| `confirmations` | just enough for `sequence` | With `--policy`: age of the coins. |

`witness` accepts two forms:

- A string such as `"2 3 <sig:key>"`: decimal numbers, `<hex>`, `<sig:key>`, `<pk:key>`, `<preimage:name>`, or `<>` for empty.
- A list such as `["02", "<sig:key>"]`: in a list, `10` is hex.

### How spends are built

- Whatever works without `forge` and with timelocks met is tried first.
- A spend that must fail still has to reach Bitcoin Core.
- If a timelock is not met, Satkiln builds the witness anyway.
- If a signature is missing, Satkiln asks you to put the key in `forge`.

### Failure reasons

Frequent Bitcoin Core reasons: `EVAL_FALSE`, `UNSATISFIED_LOCKTIME`, `SCHNORR_SIG`, `EQUALVERIFY`, `CHECKSIGVERIFY`, `INVALID_STACK_OPERATION`, `WITNESS_PROGRAM_MISMATCH`.

Bitcoin Core's tracer does not report the reason for a failure outside a script, such as a wrong key path signature. In that case, Satkiln works out the reason and marks it `(inferred)`. Whether a spend is valid is always Core's answer.

## `[[never]]`

A spend that must be impossible for whoever holds only what is listed.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Name of the check. |
| `keys` | none | Keys the attacker can sign with. |
| `preimages` | none | Preimages the attacker knows. |
| `before` | forever | `older(n)` and `after(n)` as in Miniscript: the check must hold until these are reached. |

Each limit in `before` says nothing about the other kinds of time:

- With only `before = ["after(1200000)"]`, the coins may be of any age.
- With only `before = ["older(144)"]`, time-based relative locks count as passed.

## Compatibility

- Until 1.0, the format may change.
- From 1.0 on, a file that works keeps its meaning in every 1.x version.
- New keys may be added. A version that does not know a key refuses the file instead of ignoring it.
- Names of failure reasons follow Bitcoin Core.
