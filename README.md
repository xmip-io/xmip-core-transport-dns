# xmip-core-transport-dns

DNS (Domain Name System) dynamic updates, RFC 2136 over RFC 1035, carried by UDP (User Datagram Protocol) with EDNS (Extension Mechanisms for DNS) or by TCP (Transmission Control Protocol): one update is one Stream, the TXT record it adds carrying the bytes, and the zone and owner name it writes them under its address. A Send Location sends an update adding a TXT record to a zone; a Receive Location is the server that zone's updates reach. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

Its message codec (`message`, `record`, `label`) is the estate's one DNS codec: the mdns technology reads and writes through it.

## Receiving

A Receive Location binds what its `carrier` setting chooses, UDP when left out, as its transport is opened, and keeps it (`Configured::listening`): the datagram socket (`transport::kept::Kept`), or the TCP listener and its clients' connections between their updates (`transport::serving::Serving`, `receiving::Client`). What arrives between two receives waits for the next. It says which carrier it listens over (`Transport::listens_over`), so `xmip-service --listening` gives its port as `/udp` or `/tcp` (ADR-0015, amendment 2026-12-05).

Over TCP each framed message is one turn, bounded whole by the node's `[tuning] receive_turn`: a client that stops partway is turned away and audited, and the next is served. A connection takes no next message until its update is answered; what it pipelined meanwhile waits for its own turn (ADR-0018, amendment 2026-11-14).

A Receive Location with a `zone` takes updates to that zone alone; one without takes every zone. The origin URI carries what the header knew: `dns://<peer>/<owner name>?zone=<zone>&id=<message id>`.

## Sending

A send target is `dns://host:53/<name>?zone=<zone>`, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), or `host:port` with the Location's `zone` and `name`. Over UDP the update and its answer go through one socket per address family, bound on the first send and kept (`transport::sender::Sender`), a late answer read off before the next request; over TCP the sender reuses a quiet connection to the same server with the same timeout. Each update waits for its own answer. A malformed or mismatched answer, a refusal or a lost connection discards the session. The pool never repeats the update itself. A message is at most 4,096 bytes over UDP with EDNS (`UDP_EDNS`) and 65,535 over TCP (`MAX_MESSAGE`); a larger Stream is refused in words. A send gathers the whole body, since one update carries it.

## Acknowledgement

The client waits for the answer to its update, so it is answered after the whole receive cycle, over either carrier:

- Accepted answers NOERROR.
- Refused answers REFUSED, the server declining the operation for policy (RFC 1035 section 4.1.1, among the update's codes in RFC 2136 section 2.2), which the client does not send again.
- Failed answers SERVFAIL, the server's failure, which RFC 2136 section 4.5 has the client send again.

A send of this technology answered SERVFAIL fails as retryable, any other code as permanent. A query is answered NOTIMP and an update to another zone REFUSED at once; neither is a Stream. Each update's TXT payload arrives whole.

## Security

- **The wire.** In the clear both ways: a Receive Location binds a plain UDP socket or TCP listener, without the node's guard, and a Send Location sends plain UDP or connects plain TCP.
- **What it presents.** Nothing. A Location naming a `secret` is refused as the node starts.
- **Not spoken yet.** TSIG (Transaction Signature, RFC 8945), which signs an update so the server can trust who sent it; open problem 278.

## The declaration

`src/declaration.rs` declares the settings below and the scheme `dns`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `zone` | both | optional | the zone taken or updated where the target names none |
| `name` | send | optional | the owner name the TXT record is added under |
| `carrier` | both | optional | `udp` with EDNS, or `tcp` with a length prefix; `udp` if absent |
| `timeout` | both | optional | the wait for an update, or for its answer |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
