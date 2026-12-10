# Client-side DNS scheduling notes

Goal: improve use of existing DNSTT bridges without requiring server updates.
Do not infer production Tor performance from synthetic UDP tests.

## Prior art

- [DNSTT protocol](https://www.bamsoftware.com/software/dnstt/protocol.html):
  client must provide query opportunities for server-to-client packets. The
  current implementation requests another poll on nonempty responses, lets
  queued KCP packets displace polls, and backs off its idle timer.
- [iodine lazy mode](https://github.com/yarrick/iodine/blob/master/doc/proto_00000502.txt):
  a server retains a request until downstream data or a newer request arrives.
  Existing DNSTT servers already have a limited hold (one second in this fork),
  so a client cannot assume indefinite long polling.
- [dnscat2 client](https://github.com/iagox86/dnscat2/blob/master/doc/client_architecture.md):
  continuous polling is necessary because DNS is request/response. A simple
  fixed interval trades latency against overhead.
- [Slipstream](https://github.com/EndPositive/slipstream/blob/main/docs/protocol.md#polling):
  empty polls participate in QUIC congestion accounting and may be replaced
  with data. Its server deliberately avoids holding queries. These assumptions
  cannot be copied directly into KCP or an unmodified DNSTT server.
- [SOAR client](https://github.com/getlantern/soar/blob/main/client.go):
  tracks pending DNS queries, per-path latency and loss, window occupancy,
  recovery probes, and demand for downstream query opportunities. The
  per-path feedback idea is portable; the authenticated protocol acknowledgments,
  server backlog signal, independent congestion windows and packet scheduler
  are not available in DNSTT.

## Experiments in this fork

1. Preserve original polling as baseline. Warm and responsive profiles
   change only the idle timer; data-triggered polling remains unchanged.
2. Use exact DNS transaction correlation for experimental resolver selection.
   Treat an empty valid TXT reply as success, not as lost data. Measure reply
   latency, not raw network RTT: authoritative server hold time is included.
   Never discard allowed-source replies merely because feedback state expired.
3. Test delayed server responses as well as bulk transfer. Report first-byte
   latency and queries during the pause. Compare repeated runs without
   requiring a fixed timing threshold in CI.

## Next experimental questions

- Evaluate the new `inflight` profile, which uses bounded DNS transaction
  observations to defer redundant timer-driven polls, independently of
  KCP retransmissions. It uses a one-second freshness assumption rather
  than a measured per-resolver RTT.
- Distinguish downstream demand from KCP ACK-only activity. Do not equate an
  empty DNS answer with an ACK or lost transport data.
- Emulate resolver QPS caps, burst loss, duplicate replies, asymmetric delay
  and dead/recovering paths; use a forwarding resolver in front of an
  unmodified DNSTT server.
- Evaluate bounded query pacing and per-path window sizing. Do not change
  default behavior until interactive latency, throughput and query cost have
  been evaluated together.
