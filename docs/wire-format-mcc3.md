# mcc3: the control plane keyed by the node, sealed to the owner

The scheme from lou-20 on. lou-20 also accepts the old one ([wire-format.md](wire-format.md));
lou-21 accepts only this one. No IATA anywhere: not in a topic, a key, a signature or a gate.
Every format below has worked examples, and the refusals a node or an owner must give, in
[`vectors/mcc3-vectors.json`](../vectors/mcc3-vectors.json). An implementation is correct when it
rebuilds every vector byte for byte from its inputs and gives every refusal its outcome.

Notation: `‖` is concatenation; hex is upper case; every integer is **little-endian**;
`b64url` is base64url without padding. `KEY` is the node's 32-byte Ed25519 public key as 64
upper-case hex characters. The owner's **command key** is the Ed25519 key the node holds in
`cmd.pubkey`; exactly one per node.

## Topics

| topic | publisher | subscribers | QoS | retained | payload |
|---|---|---|---|---|---|
| `mcc/cmd/<KEY>` | any login (TLS listener only) | that node only | 1 | no | a sealed command, a sealed forward, or the broker's `pong\|<8 hex>` |
| `mcc/r/<RID>` | any login | an exact `RID` only (no `+` or `#`) | 1 | no | a sealed result, or a sealed forward result |
| `mcc/alive/<KEY>` | that node only | anyone, `mcc/alive/+` allowed | 1 | **yes** | a sealed alive message, or empty |
| `mcc/ping/<KEY>` | that node only | nobody (the broker answers `pong` on `mcc/cmd/<KEY>`) | 1 | no | `ping\|<8 hex>` |
| `mcc/seen/<KEY>` | that Observer node only (lou-21) | nobody: the command server reads it | 1 | no | a signed announce the Observer heard, kind `0x53` |
| `mcc/node/<KEY>` | the command server only | anyone, `mcc/node/+` allowed | 1 | **yes** | the shared node store's entry for that node, kind `0x4E` |
| `mcc/hist/<RID>` | any token login | nobody: the command server answers | 1 | no | a history request, kind `0x51` (W-65) |
| `mcc/h/<RID>` | the command server only | an exact `RID` only; delivered to the asking client only | 1 | no | a history chunk, kind `0x48` (W-65) |

- `RID`, the reply id: 16 random bytes drawn by mccontrol once per broker session, written as 32
  upper-case hex. It travels only inside sealed commands.
- The node's last will: `mcc/alive/<KEY>`, empty, QoS 1, retained. It clears the alive message
  when the link dies.
- There is no broadcast, region, county or owner topic. A node subscribes to its own
  `mcc/cmd/<KEY>` only. A county act is one sealed command per node.
- MQTT payloads are b64url ASCII (the firmware's bridge hands the plane a C string).

## Keys

```
S        = X25519(node identity, command key)          MeshCore's ed25519_key_exchange on the node;
         = X25519(SHA-512(command seed)[0:32], u(node key))   on the owner's side, u = (1+y)/(1-y)
K_cmd    = HKDF-SHA256(ikm S, salt empty, info "mcc3/cmd/"   ‖ KEY, 32 bytes)
K_mesh   = HKDF-SHA256(ikm S, salt empty, info "mcc3/mesh/"  ‖ KEY, 32 bytes)
K_alive  = HKDF-SHA256(ikm S, salt empty, info "mcc3/alive/" ‖ KEY, 32 bytes)
K_fwd    = HKDF-SHA256(ikm S, salt empty, info "mcc3/fwd/"   ‖ KEY, 32 bytes)
```

`info` is ASCII with `KEY` in upper-case hex; an empty salt is RFC 5869's 32 zero bytes.

| key | used for | cipher | nonce |
|---|---|---|---|
| `K_cmd` | MQTT commands, MQTT results, mesh responses | ChaCha20-Poly1305 (RFC 8439) | 12 random bytes, carried |
| `K_mesh` | mesh requests only | ChaCha20 (RFC 8439), **no tag** | `00 × 8 ‖ counter (u32)` |
| `K_alive` | alive messages | ChaCha20-Poly1305 | 12 random bytes, carried |
| `K_fwd` | forwards through a relay and their results; `KEY` is the relay's | ChaCha20-Poly1305 | 12 random bytes, carried |

A sender uses a mesh counter for exactly one request content; a resend sends the same bytes. A
node seals every result with a fresh random nonce.

## The signature

Ed25519 (RFC 8032, pure) by the command key over

```
"mcc3/sig|" (9 bytes ASCII) ‖ node key (32 raw) ‖ road (0x00 MQTT, 0x01 mesh) ‖ flags (1)
  ‖ counter (u32) ‖ expiry (u32, unix seconds) ‖ RID (16 raw, MQTT only) ‖ command (UTF-8, unpadded)
```

The node key stops a command for one node verifying on another; the road byte stops an MQTT
envelope being read as a mesh one.

## Flags

| bit | value | where | meaning |
|---|---|---|---|
| 0 | `0x01` | nowhere yet | reserved: a delegation block follows in clear (`dlen (u8) ‖ block`), in the AAD and in the signed bytes after `flags`. Its content is not defined |
| 1 | `0x02` | mesh requests only | answer with zero hops (below) |
| 2-7 | | | reserved |

The flags byte is in clear and inside the signed bytes. **On MQTT (a command, a forward) a
sender always writes 0 and a node refuses any other value. In a mesh request a node takes 0 or
`0x02` and refuses any other value.** A refusal for flags is silent, counted as `bad-version`,
and comes before anything is opened.

## Command on MQTT (`mcc/cmd/<KEY>`)

| offset | size | field | AAD | sealed |
|---|---|---|---|---|
| 0 | 1 | kind `0x43` (`C`) | yes | |
| 1 | 1 | flags, 0 | yes | |
| 2 | 12 | nonce, random | yes | |
| 14 | 4 | counter | | yes |
| 18 | 4 | expiry | | yes |
| 22 | 16 | RID | | yes |
| 38 | 64 | signature (road 0x00) | | yes |
| 102 | 64 or 160 | command, zero-padded to 64, or to 160 when longer | | yes |
| 166 or 262 | 16 | Poly1305 tag | | |

AAD is bytes 0-13. **182 or 278 bytes, 243 or 371 characters**; nothing else is a command. The
command is 1..160 bytes of printable UTF-8 with no `|` and no control character (the same rule
as v1), so trailing zeros are padding.

The node, in order: a retained message is dropped; `pong|` is the ping; plane on and a command
key set (else `no-owner-key`); b64url of 182 or 278 bytes with kind `0x43` (else
`bad-fields`); flags 0 (else `bad-version`); the AEAD opens under `K_cmd` (else `sig-invalid`);
the command field holds a valid command (else `command-chars`); the signature verifies (else
`sig-invalid`). All of these are silent: nothing is answered before the command is authentic.
From there every outcome is answered on `mcc/r/<RID>`: counter above the last accepted
(`replay`), expiry (`expired`, `no-clock`, `expiry-too-far`), deny list, rate limit, then the
counter is persisted and the command runs. A whole `time <epoch>` is judged by its own expiry
instead of the node's clock (below, lou-21). The node subscribes only its own `mcc/cmd/<KEY>`, so
it makes no topic check of its own.

The rate limit: 50 commands in any 3600 s on both roads together; separately 2 transmit commands
(`trigger ...`) in any 3600 s; separately (lou-21) one remote `advert` or `advert.zerohop` in any
1800 s, answered `rate-limited` with the minutes to wait. A refused command spends nothing.

`rekey <new public key>` (lou-20; 43 base64url characters, the 32 bytes of the new command key) is
a command like any other, signed by the key in use: the node keeps the new key waiting for 60
minutes and takes it once a command signed by it arrives, answering that one under the new key.
The console has no `rekey`.

## Result on MQTT (`mcc/r/<RID>`)

| offset | size | field |
|---|---|---|
| 0 | 1 | kind `0x52` (`R`), AAD |
| 1 | 12 | nonce, random, AAD |
| 13 | 256 or 512 | sealed with `K_cmd`: counter (u32) ‖ code (u8, [results.json](../data/results.json)) ‖ node clock (u32, 0 unset) ‖ command length (u8) ‖ command ‖ reply, zero-padded to 256, or 512 when longer |
| +256/512 | 16 | tag |

**285 or 541 bytes, 380 or 722 characters.** The reply is cut to fit 512, on a UTF-8 character
boundary. No node id in clear: the owner tries the `K_cmd` of each node it awaits on this RID and
matches the counter. Results are not signed: only the node and the owner hold `K_cmd`.

## The mesh road: request (ANON_REQ sub-type `0xC2`)

A MeshCore anonymous request to the node's key through the owner's companion, always exactly the
136-byte maximum. **No AEAD tag** (operator decision 2026-11-18): the content is encrypted, and
its integrity and authenticity are the signature inside.

| offset | size | field | |
|---|---|---|---|
| 0 | 4 | tag (the companion writes it; the app sends the other 132) | clear |
| 4 | 1 | sub-type `0xC2` | clear |
| 5 | 1 | flags: 0, or `0x02` (answer with zero hops) | clear |
| 6 | 4 | counter | clear; the nonce |
| 10 | 4 | expiry | ChaCha20 under `K_mesh` |
| 14 | 64 | signature (road 0x01, no RID) | ChaCha20 |
| 78 | 58 | command (1..**57** bytes), zero-padded; the last byte is always 0 | ChaCha20 |

The keystream is RFC 8439 ChaCha20 under `K_mesh`, nonce `00 × 8 ‖ counter`, **starting at block
counter 1**: exactly ChaCha20-Poly1305's ciphertext with its tag dropped, so every library that
has the AEAD has this too. The node reads the first 136 bytes of the decrypted datagram.

The node, in order, all silent: `0xC2`, plane on, `cmd.mesh` not off; flags 0 or `0x02`
(`bad-version`); a command key set; counter above the last accepted (`replay`, before any
decryption); decrypt; the field ends in 0 and holds a valid 1..57-byte command (`command-chars`);
the signature (`sig-invalid`); a counter not answered before since boot (`replay`, silent: a
resend of an answered request is not answered twice); the mesh answer budget. Answered from
there: road open (else
`mesh-closed`, 19), expiry (skipped while the clock is unset), deny list and mesh allowance, rate
limit, persist, run.

**Why a flipped bit cannot pass without a tag.** ChaCha20 is malleable: flipping a ciphertext
bit flips the same plaintext bit. Every plaintext byte after the counter is under the signature:
the expiry and the command are in the signed bytes, and the signature is the signature. Padding
is the command field's fixed length, so the unpadded command is a function of the whole field: a
change in the padding either puts a non-zero byte after a zero (the character rule refuses it)
or changes the signed command. A changed counter changes both the keystream and the signed
counter; a changed sub-type is refused before decryption, and so is a changed flags byte, except
between 0 and `0x02`, which the signature covers. The vectors flip a bit in
each region; mccontrol-cli's suite flips two bits of every byte from the counter to the end.

**Flags `0x02`: answer with zero hops.** With the bit set, every answered outcome goes back as
one direct transmission with an empty path to the sender, however the request arrived. Without
it nothing changes. The bit is signed, so nobody on the way can set or clear it. A sender sets
it only in a request it forwards through a relay with route 0 and path length 0 (below), where
the node is known to hear the relay; never through a companion, whose stored path can be stale.
If the link works one way only, the answer is lost though the command ran: that reads as no
answer, as any silence does.

## The mesh road: response

| offset | size | field |
|---|---|---|
| 0 | 4 | tag, echoed |
| 4 | 1 | kind `0x52`, AAD |
| 5 | 12 | nonce, random, AAD |
| 17 | 9 + n | sealed with `K_cmd`: counter (u32) ‖ code (u8) ‖ node clock (u32) ‖ reply (n ≤ 125 bytes in a datagram; in a path return, which carries the path back, n ≤ 119 less the path's bytes) |
| 26 + n | 16 | tag |

Not padded (airtime). The response keeps its tag: the node does not sign it. The companion that
carries it cannot read it.

MeshCore carries a datagram in whole 16-byte cipher blocks and hands it over zero-filled to the
block edge, so a receiver may see up to 15 zero bytes after the tag (a 55-byte response arrives
as 60). The opener tries the length it was handed, then drops one trailing zero byte at a time,
at most 15: the tag says which length is the response.

## A forward through a relay (`mcc/cmd/<RELAY KEY>`)

A **relay** is a node on MQTT that transmits its owner's mesh request to another node, the
**target**, and returns the answer over MQTT. The request inside is an ordinary mesh request,
signed by the owner for the target; the relay cannot read a `0xC2` request or its response. A
forward runs nothing on the relay. With `relay own` a relay serves only the holder of its own
command key; from lou-21, with `relay any` (the default there), it also takes a **guest forward**
from anyone (below).

A forward and its result are authenticated by the AEAD under the relay's `K_fwd` alone. They are
not signed.

| offset | size | field | |
|---|---|---|---|
| 0 | 1 | kind `0x46` (`F`) | clear, AAD |
| 1 | 1 | flags, 0 | clear, AAD |
| 2 | 12 | nonce, random | clear, AAD |
| 14 | 4 | forward counter | sealed with `K_fwd` |
| 18 | 4 | expiry, at most 300 s ahead of the relay's clock | sealed |
| 22 | 16 | RID: the result goes to `mcc/r/<RID>` | sealed |
| 38 | 32 | the target's public key | sealed |
| 70 | 1 | route (below) | sealed |
| 71 | 1 | path length, MeshCore's encoding: bits 6-7 hash size − 1, bits 0-5 hash count; 0 = no hops | sealed |
| 72 | 57 | path, zero-padded; used only with route 0 | sealed |
| 129 | 1 | body length: 132 for `0xC2`, 74..132 for `0xC1` | sealed |
| 130 | 132 | body, zero-padded: the mesh request from its sub-type byte on, exactly what a companion is handed | sealed |
| 262 | 16 | Poly1305 tag | |

AAD is bytes 0-13. **278 bytes, 371 characters.** A command can be 278 bytes too: the kind byte
tells them apart, after b64url decoding and before any key is used.

| route | name | what the relay sends |
|---|---|---|
| 0 | direct | along the path given. Path length 0 is one transmission with no hops: the target is the relay's neighbour |
| 1 | flood | a flood in the relay's region home (its default scope when it has no region home) |
| 2 | flood-wide | a flood in the relay's default scope (un-scoped when it has no scope at all) |

A path length is valid when its hash size is 1, 2 or 3 bytes and hash size × hash count fits the
field (57 bytes here, 64 in a result).

The sender keeps one forward counter per relay, `max(unix now, last + 1)`, stored before it
sends and apart from the relay's command counter.

The relay, in order:

| check | else |
|---|---|
| b64url of 278 bytes with kind `0x46` | not a forward |
| flags 0 | silent, `bad-version` |
| a command key set | silent, `no-owner-key` |
| the AEAD opens under `K_fwd` | silent, `sig-invalid` |
| *authentic: every outcome from here is answered on `mcc/r/<RID>`* | |
| `relay` is `own` | status `off` |
| the clock is set | `clock-unset` |
| now ≤ expiry ≤ now + 300 | `expired` |
| forward counter above the last accepted one (kept in RAM; accepted here, before the body is judged) | `replay` |
| body: length 132 and first byte `0xC2`, or (a lou-20 relay only; from lou-21 this too is `bad-body`) length 74..132 and first byte `0xC1`; route 0, 1 or 2; a valid path length; the target is not the relay itself | `bad-body` |
| no other forward waiting | `busy` |
| budget: airtime left in the quarter, and for a flood its gap, the day's 100 and the hour's 2 wide ones (below) | `rate-limited` |
| the request is built and queued | `send-failed` (no budget spent) |
| a response from the target within 120 s | `no-answer` |

The deny list, the command counter and the command rate limit are not involved: on the target
they apply to the request as to any mesh request.

## Forward result (`mcc/r/<RID>`)

| offset | size | field |
|---|---|---|
| 0 | 1 | kind `0x66` (`f`), AAD |
| 1 | 12 | nonce, random, AAD |
| 13 | 256 | sealed with `K_fwd`, below, zero-padded |
| 269 | 16 | tag |

**285 bytes, 380 characters.** A result can be 285 bytes too: the kind byte tells them apart.

| offset | size | field |
|---|---|---|
| 0 | 4 | forward counter, echoed |
| 4 | 1 | status (below) |
| 5 | 4 | relay clock, 0 unset |
| 9 | 1 | sent: 0 nothing, 1 direct, 2 flood |
| 10 | 1 | SNR of the answer as the relay heard it, signed, in quarter-dB; `0x80` = none |
| 11 | 1 | path length of the path the answer taught, MeshCore's encoding; `0xFF` = none |
| 12 | 64 | that path, zero-padded: from the relay to the target, for the next forward with route 0 |
| 76 | 1 | response length, 0..167 |
| 77 | 167 | the target's response after its 4-byte tag: for `0xC2`, `0x52 ‖ nonce ‖ sealed under the target's K_cmd`; for `0xC1`, the plain v1 response |

| status | name | meaning |
|---|---|---|
| 0 | `answered` | the response is in the result |
| 1 | `no-answer` | sent, nothing came back in 120 s. **Not a refusal**: the target may have run the command |
| 2 | `off` | `relay off` |
| 3 | `expired` | the expiry has passed, or is more than 300 s ahead |
| 4 | `replay` | the forward counter was not above the last. MQTT can deliver one forward twice: the copy gets `replay` while the first may still be sent and answered |
| 5 | `bad-body` | the body, route, path or target was refused |
| 6 | `busy` | another forward is waiting |
| 7 | `rate-limited` | no airtime left for now, or a flood limit |
| 8 | `clock-unset` | the relay has no time yet |
| 9 | `send-failed` | no packet could be built or queued |
| 10 | `guest-cap` | a guest forward (lou-21): this guest key has had its floods for the day (`relay.guest`) |
| 11 | `guests-full` | a guest forward: all guests together have had half the relay's floods for the day, or half its airtime for the quarter hour |
| 12 | `target-cap` | a guest forward: the target has had its 10 floods from guests for the day |

Their texts for a person are in [results.json](../data/results.json) under `forward`. With
status 2 and up this delivery sent nothing. After `replay` an owner keeps waiting for the answer to the
first one, and never says that nothing was sent.

The owner tries the `K_fwd` of each relay it awaits on this RID when the kind is `0x66`, matches
the forward counter, then reads the response exactly as a companion's: put four zero bytes in
front and open a `0xC2` response under the **target's** `K_cmd`; read a `0xC1` response as the v1
mesh response.

mccontrol-cli and mccontrol-web build a forward with a `0xC2` body only, and refuse the relay road
to a target older than lou-20 before anything is sent.

## A guest forward through someone else's relay (lou-21)

The same forward, sealed so that anyone can make one and only its maker can read the result. It
carries a **guest key** in clear: an Ed25519 public key the relay has never been given.

```
guest seed  HKDF-SHA256(command seed, salt empty, info "mcc3/guestkey/"), 32 bytes
guest key   the Ed25519 public key of that seed
K_gfwd      HKDF-SHA256(X25519(guest key, relay identity), salt empty, info "mcc3/gfwd/" ‖ relay KEY)
```

The relay's `KEY` in the info is its 64 upper-case hex characters, as for `mcc3/fwd/`. mccontrol
derives the guest key again from the command seed each time: it is never stored and never shown,
and nobody but the owner can link it to the command key. The firmware takes any valid Ed25519 key
there; the derivation is the tools' choice, fixed here so that both tools agree byte for byte.

| offset | size | field | |
|---|---|---|---|
| 0 | 1 | kind `0x47` (`G`) | clear, AAD |
| 1 | 32 | the guest key | clear, AAD |
| 33 | 12 | nonce, random | clear, AAD |
| 45 | 248 | a forward's fields from the counter on: counter, expiry, RID, target, route, path length, path, body length, body | sealed with `K_gfwd` |
| 293 | 16 | Poly1305 tag | |

**309 bytes, 412 characters.** The result is an ordinary forward result (kind `0x66`) sealed
under `K_gfwd`. The relay counts the forward counter per guest key, in a ring of the last 16
keys; a key pushed out starts again, and the 300 s expiry bounds a replay. It answers `off`
unless `relay` is `any`, and refuses with 10 to 12 when the caps of the relay settings are spent.

## The shared node store (lou-21)

A node without Wi-Fi floods a **signed announce** of 165 bytes (protocol.md 12.4). Any lou-21
Observer node that hears one whose signature verifies publishes it once on `mcc/seen/<its KEY>`:

`b64url( 0x53 ‖ the announce's bytes 1..164 ‖ SNR i8, quarter dB ‖ hops u8 ‖ via u8 )`, 168
bytes, 224 characters; via 0 a zero-hop state packet, 1 direct along a path, 2 a flood.

The command server checks the node's signature, keeps the newest announce per node by
`(boot, sequence)` with the first 4 Observers to report it and the 4 of the announce before, and
publishes, retained, on `mcc/node/<node KEY>`:

`b64url( 0x4E ‖ the announce's bytes 1..164 ‖ count u8 ‖ count × ( Observer key 32 ‖ arrival
u32, the server's clock ‖ SNR i8 ‖ hops u8 ‖ via u8 ‖ list u8, 0 current, 1 previous ) )`,
166 bytes and 40 a catcher.

The owner reads `mcc/node/+`: the owner tag with its own command key, then the signature, then the
seal; the rest is someone else's. The Observers in an entry are the relays that can reach that node.

## Relay settings

- `set relay any|own|off`, `get relay`. Default `own` on lou-20 and `any` from lou-21, on
  Observer images with the plane; other images do not know the setting. An ordinary command:
  not on the deny list. On the wire (`/mqttcontrol`) own is 0, off 1, any 2.
- `set relay.guest <0-100>`, `get relay.guest` (lou-21): the floods a day one guest key may have,
  default 10. All guests together have at most half the relay's floods (50 of 100) and are
  admitted only while less than half of the current quarter hour's airtime is spent; each target
  has at most 10 floods a day from guests. Counted in RAM, again at midnight UTC and at a restart.
  A guest forward never takes the last of the four arrival places, and the owner's forward waits
  behind a held guest forward instead of being refused `busy`.
- `get relay` answers `> own, forwarded <n>, answered <n>, refused <n>, <idle|burst|cooldown>,
  <s.s> s airtime left, floods today <n> of 100`, or `> off`.
- Fixed: one forward waiting at a time, a 120 s wait, a 300 s expiry window, and the budget:
  - **Airtime** (operator 2026-11-23). The first request opens a burst of 15 minutes in which the
    relay's requests may fill 5 % of the time (45 s on the air), the 15 minutes after it hold 1 %
    (9 s), and the request after that opens the next burst. Counted in the radio's own estimate
    for each request; the request that crosses the line is the last one sent.
  - **Floods**, which cost every repeater that hears them: at least 60 s apart in a burst and
    300 s in a cooldown, 100 in a day, and 2 an hour for those that leave the relay's region home
    (route 2, or route 1 on a relay with no region home).
- A node's answers over the mesh road have the same airtime budget (5 %, then 1 %); it replaces
  one answer a minute. A request over the budget is not answered. The general command budget, on
  every road, is 50 an hour from lou-20 (10 before): the 51st is answered `rate-limited`.
- The budgets are kept in RAM: a restart opens a burst. (A cooldown after every boot was built
  and withdrawn on 2026-11-23: it surprises whoever has just installed or restarted a node.)
- **A flooded request is answered 15 to 30 s after it arrives**, at random, once its copies have
  died down around the node; a direct one after 300 ms. A sender therefore waits 90 s for an
  answer over the mesh (a relay waits its 120 s).
- **The way back.** The answer to a flooded request is a flooded path return. Whoever receives it
  sends MeshCore's reciprocal path direct to the node: the path the answer took. A relay does so
  (counted in its airtime budget); a companion does of its own accord. The node listens to a
  sender for it for five minutes after answering, keeps the path in RAM for the three senders
  answered last, and answers their later direct requests along it. With no such path the answer
  to a direct request is flooded in the node's default scope. A direct command that stays
  unanswered is cured by one flooded command, whose answer renews the path both ways.
- A request answered with a refusal is remembered by its counter until the next restart, and
  is not answered a second time.
- A release candidate's revision ends in `rc` or `rcN`: `v1.18.0-lou-20rc`, and in a version
  string `-lou-20rc-arrc-`. It is revision 20; the feature token is the one after it.
- `get sensors` (lou-20, both roads, mesh-only images too) answers one line of at most 125 bytes:
  `> batt=3881mV mcu=21.5C temp=23.5C hum=40.5% temp/2=-4.5C`. `batt` and `mcu` are the board's;
  the rest is what its sensors report, with the channel after a slash when it is not the node's
  own. No position. `get stats` is answered on a mesh-only image too.

## Alive (`mcc/alive/<KEY>`, retained)

| offset | size | field |
|---|---|---|
| 0 | 1 | kind `0x41` (`A`), AAD |
| 1 | 12 | nonce, random, AAD |
| 13 | 160 | sealed with `K_alive`, below |
| 173 | 16 | tag |

**189 bytes, 252 characters**, whatever the content. Plaintext, zero-padded to 160:

| offset | size | field |
|---|---|---|
| 0 | 4 | boot counter, persisted, +1 every boot |
| 4 | 4 | sequence since boot, from 1 |
| 8 | 4 | uptime, seconds |
| 12 | 4 | node clock, 0 unset |
| 16 | 4 | last accepted command counter |
| 20 | 4 | alive interval in force, seconds |
| 24 | 1 | flags: bit 0 reserved, never set (lou-20 set it while it kept the old scheme's topic), bit 1 Observer uplink build, bit 2 auto-reply build, bit 3 clock set, bit 4 relaying is on (`relay own` or `any`, on an image that can relay) |
| 25 | 1 | `cmd.mesh`: 0 off, 1 on, 2 auto |
| 26 | 4 | command-key fingerprint: its first 4 bytes |
| 30 | 1 | key set via: 0 USB, 1 admin login, 2 `rekey` |
| 31 | 1 | battery (lou-21): 2500 + 20 × b mV; 0 no reading (and every node before lou-21), 255 at 7.6 V or more, under 2520 mV as 1 |
| 32 | 1 + n | firmware version, n ≤ 31 |
| … | 1 + n | region home, lower case, n ≤ 29, 0 when none |
| … | 1 + n | node name, n ≤ 32 |
| … | 1 | `at` runs carried (lou-23; 0 before, where this byte is padding) |
| … | 4 + 4 + 1 + n | per run, newest first: its number, the node clock when it ran, the answer, n ≤ 40 |

The runs (lou-23, operator 2026-12-15) are the last of the node's 4 kept `at` results that fit:
each is taken while 9 bytes or more are left, its answer cut on a character boundary to what is
left and to 40 bytes; the first that does not fit ends the list. With every string at its longest
32 bytes are left, so one run always fits, its answer cut to 23 bytes. The full list is the
answer to `at`.

Strings are length-prefixed UTF-8, cut on a character boundary. Sent after the plane connects
(+ 0-120 s), then every `interval × U(0.5, 1.5)` (`set alive.interval`, 5..1440 minutes, default
15), and 5-60 s after a reconnect, a key change, `region home` or an interval change. No key set:
no alive.

The owner subscribes `mcc/alive/+`, computes and caches `S` per node key, and tries `K_alive`:
what opens is its node; what does not is someone else's (or rekeyed away). An empty payload is the
will: offline. A higher `(boot counter, sequence)` replaces a lower one.

## The owner's node book (`mcc/book/<ID>`, retained; from mccontrol, W-42)

One sealed, retained message per owner key: the owner's list of nodes and what the tools have learned about each, shared by every mccontrol and the Home Assistant integration holding that key. The broker stores it unread under an ID only the key can compute. Nothing is sent on the air. The `book` section of `vectors/mcc3-vectors.json` is the byte-for-byte example.

### Keys

The command seed is the owner's 32-byte Ed25519 seed (as for `guest_seed`, `mcc3.py`). Both values are made
again from it each time, never stored:

| name | derivation | use |
|---|---|---|
| book ID | HKDF-SHA256(seed, salt empty, info `"mcc3/bookid/"`, 32 bytes) | topic `mcc/book/<ID as 64 upper-case hex>` |
| K_book | HKDF-SHA256(seed, salt empty, info `"mcc3/bookkey/"`, 32 bytes) | ChaCha20-Poly1305 key |

The signature is by the command key itself (the Ed25519 key from the seed), so a reader checks it against
the owner's public key, which it has.

### The message

base64url, no padding, retained, on `mcc/book/<ID>`:

```
'B' (0x42) ‖ format (1, = 1) ‖ nonce (12) ‖ ChaCha20-Poly1305[K_book](plain) ‖ tag (16)
AAD   = the 14 bytes before the ciphertext ‖ the 32 raw ID bytes   (a book cannot be moved to another ID)
plain = counter (u64 LE) ‖ signature (64) ‖ body length (u16 LE) ‖ body ‖ zero padding
signature = Ed25519(command key, "mcc3/book|" ‖ ID (32 raw) ‖ counter (8) ‖ length (2) ‖ body)
```

The padding makes `2 + length + padding` a multiple of 256, so the size says little about the list. Total
size: 14 + 8 + 64 + 256·k + 16 = 102 + 256·k bytes, k = 1..23; at most 5 990 bytes, 7 987 base64url
characters (under the broker's 8 kB cap and Mosquitto's `max_packet_size 16384`). The broker accepts only
these lengths (or an empty payload, which clears the book).

A reader refuses, silently and without changing anything: a wrong first byte or format, a length not of
the form above, a tag that fails, a bad signature, a body length beyond the plaintext, a body that does not
inflate or parse.

A rightly signed book is merged whatever its counter: a writer whose clock is behind writes a lower one, and
refusing it would lose that writer's change at the next write. Merging loses nothing, so an older book put
back does no harm either, with one exception: a removal that was dropped for size (see Writing) can come
undone. `open_book` can still be given a last counter and then refuses a lower one (`old-counter`).

### The body

Raw DEFLATE (RFC 1951, zlib `wbits=-15`) of canonical JSON: keys sorted, no spaces, UTF-8.

```json
{"v":1,"at":1796000000,"by":"cli","nodes":{
  "<KEY 64 upper hex>":{"added":1795000000,"removed":null,"f":{
     "name":["Meadow",1795000000],
     "ver":["v1.18.0-lou-21-arrc",1795900000],
     "meshOnly":[true,1795000000],
     "relayChoice":[{"relay":"<KEY>","route":"flood"},1795500000],
     "relayHears":{"<RELAY KEY>":[{"hears":true,"snr":-6.5},1795800000]},
     "relayPaths":{"<RELAY KEY>":[{"len":2,"path":"a1b2"},1795800000]}}}}}
```

- `at` and `by` (`cli`, `web` or `ha`) say who wrote it last; they take no part in merging.
- Plain fields are `[value, t]`, t in Unix seconds of when that fact was learned: `name` (the owner's label),
  `ver`, `meshOnly`, `relayChoice` (`{relay, route}` or null).
- Fields kept per relay are maps of the relay's whole key to `[value, t]`: `relayHears` (`{hears, snr}`) and
  `relayPaths` (`{len, path}` or null).
- Never in the book: notes, counters, history, alive messages, the catchers, relay misses, groups, region,
  any command text, any secret.
- A field or node key a client does not know is carried through unchanged.

### Merging

`merge(a, b)` is commutative and idempotent:

1. Per node, per plain field: the larger `t` wins; on equal `t`, the larger canonical JSON of the value wins.
2. Per relay inside a per-relay field: the same rule.
3. `added` and `removed` each take the larger of the two (null is smallest).
4. A node is **listed** when `removed` is null or `added > removed`.
5. Evidence (an alive message, the shared node store, an answer) updates fields only and never sets `added`,
   so a node the owner removed stays out when it is heard again. Only an owner's add (by key, or by adopting a
   discovered node) sets `added = now`.
6. A name has a time that says whose it is: under 1000000000 the node gave it itself (1, one more each time it
   changes), 1000000000 the owner gave it before the list had times, later the owner gave it then. A name the
   owner cleared is `["", t]` with the time of the clearing. It stays in the list; the node's own name may stand
   in for it on the screen, but is not written over it. The cases are `book.names` in `mcc3-vectors.json`.

### Writing

- One connection per write: subscribe to the exact topic, take the retained book (wait at most 2 s), merge,
  and publish retained only when the merged document differs from what came in (ignoring `at` and `by`).
- Counter written = max(now in seconds, highest counter seen + 1). It orders a client's own writes only.
- At most one write a minute per client; a change in between marks the book dirty and is written next time.
  A last write in the future (the clock was ahead) does not hold the next one.
- Write again when the stored book's `at` is over 30 days old, so the server's 180-day expiry never drops a
  book in use.
- Too big for k = 23: first drop the fields of removed nodes, then the oldest removal entries, those of nodes the server's book still lists last (the program that lists one would write it back for ever). At least one of those must stay: without room for it the book is too big. Still too big:
  write nothing and tell the owner.

### Reading

Readers subscribe to the exact `mcc/book/<ID>` only, never `mcc/book/+`: the broker cannot refuse an
overwrite or an empty publish from any login, so the ID is kept unknowable, like `mcc/r/<RID>`. Read at
unlock (web, Home Assistant) or at the start of `devices`, `discover` and `send` when the last read is over
5 minutes old (terminal tool). Home Assistant stays subscribed and merges each change as it arrives.

### Switching it off

A setting per key, on by default, said plainly at first use ("your node list is kept sealed on the command
server so your other mccontrol and Home Assistant see it; only your key opens it"). Off asks for confirmation,
publishes an empty retained message (the server's copy is gone), and stops reading and writing.

### After a key replacement

The merged book is written under the new key's ID; the old one is left to expire (180 days).

## History (`mcc/hist/<RID>`, `mcc/h/<RID>`; from the command server, W-65)

The command server keeps, per node key, what arrived for it, unread: each alive message and each
newer announce, with the time it arrived by the server's clock. mccontrol fetches it over MQTT and
opens each record with the keys it already has, as it would the live message, so a battery curve
(and the boots and uptime) can be drawn back over months. Nothing is sent on the air and no
firmware changes. `vectors/history-vectors.json` holds the byte-for-byte examples; the constants
are `mcc3_history` in `data/protocol.json`.

**There is no opt-out.** Every node's history is kept. The server learns only the key, the kind and
the arrival time, which anyone subscribed to `mcc/alive/+` can record too; it holds no key and opens
nothing.

### The record

194 bytes:

| offset | size | field |
|---|---|---|
| 0 | 4 | arrival, Unix seconds by the server's clock |
| 4 | 1 | kind: `0x41` (`A`) alive, `0x4D` (`M`) announce, `0x4F` (`O`) offline |
| 5 | 189 | `A`: the alive message's 189 bytes as published; `M`: the signed announce's bytes 1..164 (byte 0, the key's first byte, is left out), then 25 zeros; `O`: 189 zeros |

What is recorded:

- `A`: each alive the node publishes itself on `mcc/alive/<KEY>`, never the retained copy the
  broker checks again when a reader subscribes.
- `O`: each empty alive (the node's will, or an empty publish): the node went offline.
- `M`: each announce that replaces the stored one in `mcc/node/<KEY>` by a higher (boot,
  sequence): once, however many Observers report it.

A reader opens `A` with `K_alive` and `M` (byte 0 made again from the key) with the owner tag, the
node's signature and `K_malive`, exactly as the live message. One that does not open is another
owner's node (or altered) and is dropped silently.

### Request

The client subscribes to the exact `mcc/h/<RID>` first, then publishes, not retained, on
`mcc/hist/<RID>` (a token login; `RID` 32 upper-case hex, drawn as for `mcc/r/<RID>`):

```
b64url( 'Q' (0x51) ‖ start (u32) ‖ count (u8, 1..32) ‖ count × node key (32) )
```

6 + 32·count bytes, at most 1030. It asks for the records that arrived at or after `start`; a client
that caches asks from its newest cached arrival + 1.

### Answer

The server answers on `mcc/h/<RID>`, not retained, to the asking client's id only: a second client
subscribed to the same topic receives nothing. Each chunk:

```
b64url( 'H' (0x48) ‖ chunk number (u16, from 0) ‖ flags (u8) ‖ node key (32) ‖ n × record )
flags: bit 0 the last chunk; bit 1 cut short by a cap (set with bit 0)
```

- n is 0..62, so a chunk is at most 36 + 62·194 = 12 064 bytes, 16 086 characters: with its topic
  and header the MQTT packet stays under Mosquitto's `max_packet_size 16384`.
- A chunk holds one key's records, oldest first; keys come in the request's order. A key with no
  record has no chunk.
- At most 512 chunks an answer (about 8 MB, inside Mosquitto's default queue of 1000 messages),
  and a chunk goes only while the login's answer text in the last hour stays within 16 MiB. The
  last chunk sent is then flagged cut; the client asks again, per key, from after the last record
  it got.
- No record at all, or no budget left: one chunk, flagged last (and cut when it is the budget),
  with a zero key and no record.
- A malformed request, or one over 60 requests an hour, is refused at publish and gets no answer.

### What is kept

The server thins each key's file at least once a day (a share of the keys at each hourly sweep), so
a record may outlive its tier by up to a day. By age = now − arrival:

| age | kept |
|---|---|
| under 7 days | every record |
| 7 to 90 days | the first `A` and the first `O` of each hour (arrival // 3600) |
| 90 to 400 days | the first `A` and the first `O` of each 6 hours (arrival // 21600) |
| under 400 days | every `M` |
| 400 days or more | nothing; a key with no record left loses its file |

"The first" is: a record is dropped when the last kept record of the same kind, in file order, falls
in the same bucket. A node at the default 15 minutes holds about 4 400 records, 860 kB.

### Limits

- At most 32 keys a request, 60 requests and 16 MiB of answer text an hour per login, 512 chunks
  an answer.
- At most 50 000 keys stored; a new key past that is not recorded.
- lou-20 nodes send no battery (byte 31 is 0); their boots and uptime are still recorded. Announces
  start with lou-21.

## What the vectors hold

`vectors/mcc3-vectors.json`, made from fixed seeds (counting bytes; on no node) and fixed nonces:

| section | what |
|---|---|
| `constants` | topics, labels, kinds, sizes |
| `keys` | the seeds, public keys, `S` from both sides, `K_cmd`/`K_mesh`/`K_alive`/`K_fwd` for the node, a second node and a second owner |
| `commands` | MQTT commands: signed bytes, signature, payload (both pads, UTF-8, the longest) |
| `results` | MQTT results: a success, an answered refusal, a reply cut to 512 |
| `mesh_requests` | the 136 bytes and the 132 the app sends, the plaintext, the signature; V3z is V3 with flags `0x02` |
| `mesh_responses` | a sealed mesh response |
| `forwards` | F1 (direct, no hops, the target's `0xC2` request with the zero-hop flag) and F2 (a flood in the region home, the target's `0xC2` request): every field, the payload, and what the relay opens. The node of the vectors is the relay, the second node the target. A `0xC1` body, which a lou-20 relay also sent, is answered `bad-body` from lou-21 (a refusal vector) |
| `forward_results` | F3 (answered, V4 as its response) and F4 (no answer, a taught path) |
| `guest_forwards` | G1: the owner's guest key from the command seed, `S` with the relay, `K_gfwd`, a guest forward through the second node to the node, what the relay opens, and a `guest-cap` result |
| `alive` | four alive messages and their opened fields, one with a battery |
| `refusals` | a bit flipped in each region of each message, flags that are refused, the wrong node, the wrong owner, the wrong road in the signature, a replay, a forward's body, route, path and target rules, with the outcome |
| `not_built` | commands a sender must refuse before signing |

`vectors/history-vectors.json` (W-65), from the same seeds:

| section | what |
|---|---|
| `constants` | topics, kinds, sizes, flags, the tiers and the caps (as `mcc3_history`) |
| `keys` | the command key, the node, a second node, `K_alive` and `K_malive` of the node |
| `records` | R1 the `alive` vector "battery 3920 mV", R2 the firmware's announce A1 (`malive-vectors.json`), R3 an offline mark: the published bytes, the record, the opened fields |
| `topics` | the request and reply topics for the vectors' `RID` |
| `requests` | one key from the start; two keys since an arrival |
| `answers` | the stored records and the chunks: a key with none, a start after a record, nothing (the empty last chunk), 63 records in two chunks (62 and 1), and cut by a budget (`budget`) or a chunk limit (`max_chunks`) |
| `thinning` | records at each tier edge, by age, and whether the sweep keeps each |
| `refusals` | requests, chunks and records that are not of the format, with the outcome |

## lou-20: the settings' names, and a clock step over the mesh

From lou-20 the plane's settings are `cmd` (`set cmd on [<host>]|off`, `get cmd`), `cmd.pubkey`,
`cmd.slot`, `cmd.mesh`, `cmd.debug`, `cmd ping`, and relaying is `relay` (`set relay off|own`,
`get relay`; lou-21 adds `any` and `relay.guest`). The names before lou-20 (`mqtt.cmd.*`, `mqtt.relay`) are unknown to it; nodes on
lou-19 and older know only those. Stored settings carry over unchanged: the names are not stored.

The mesh road admits `time <epoch>` (ten digits, at least 1 January 2025): the node steps its
clock forward to it when the time is at or before the command's own expiry by 3600 s at most,
judged without the node's clock. Over MQTT `time` stays denied on lou-20.

## lou-21: the clock either way, on both roads

From lou-21 a whole `time <epoch>` is admitted over MQTT too, by the same rule, and the node sets
its clock to it forward or back (operator 2026-11-30), answering `OK - clock back N s` or
`forward`. The counter refuses a replay, so an old step cannot move a clock back again. Any other
`time` stays denied. A node of the same owner also takes the time from its owner's adverts
(firmware `docs/upkeep.md`, "The owner's mesh clock"); that is not on the plane.
