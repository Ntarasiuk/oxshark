# Contributing

- `cargo test -p oxshark-core` runs the engine tests. `cargo clippy --workspace` should stay clean.
- To add a protocol, read [docs/dissectors.md](docs/dissectors.md). A dissector is one function plus a field table.
- Check a dissector against Wireshark with `python3 tools/compare.py PROTO capture.pcap -v`. It lists every field that differs from `tshark`.
- Write dissectors from the protocol specification. Do not copy Wireshark code or tables: it is GPL, oxshark is MIT/Apache-2.0.
- Do not attach captures that hold private traffic to issues.
