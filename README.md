<img src="crates/oxshark-gui/assets/icon.png" width="96" align="right" alt="">

# oxshark

A fast packet analyzer in Rust: a desktop app and a `tshark`-style command line on one engine.

It opens and filters gigabyte captures in under a second, uses Wireshark's display filter language and field names, and can use an installed Wireshark for the protocols it does not decode itself yet.

![oxshark showing a capture](docs/img/main.png)

> **Status: early (0.1).** The common protocols are native. Read [Wireshark parity](#wireshark-parity) before you rely on it.

## Speed

A 1.34 GB capture of 2 million packets, on an M3 Max:

| | oxshark | tshark 4.6.7 |
|---|---|---|
| Open and index | 0.5 s | |
| Filter `tcp.port == 443 && ip.addr == 10.0.0.5` (57 matches in both) | 0.6 s | 16.5 s |
| Print all 2 million summary lines | 1.0 s | |

Each time is a whole command, from start to exit. The capture is synthetic; `tools/gen.py big.pcap 2000000` writes the same one.

## Install

Download a build from [Releases](https://github.com/Ntarasiuk/oxshark/releases), or build it with Rust:

```sh
cargo install --git https://github.com/Ntarasiuk/oxshark oxshark oxshark-gui
```

The macOS app is not notarized, so macOS blocks a downloaded copy: allow it under System Settings → Privacy & Security, or run `xattr -dr com.apple.quarantine Oxshark.app`.

Linux needs `libpcap-dev`, and `libgtk-3-dev` for file dialogs. Windows needs [Npcap](https://npcap.com) to run and its SDK to build. macOS needs nothing else.

Live capture needs access to the network device:

- **macOS:** install Wireshark's ChmodBPF helper, or run `sudo chmod o+rw /dev/bpf*` after each boot.
- **Linux:** `sudo setcap cap_net_raw,cap_net_admin=eip $(which oxshark)`, and the same for `oxshark-gui`.

## Desktop app

```sh
oxshark-gui capture.pcapng
```

- The list, protocol tree and bytes stay in sync. Right-click anything to filter, follow, graph, count or colour by it.
- `⌘K` (`Ctrl+K`) searches every command, field and packet number.
- The filter bar completes field names and shows mistakes as you type.
- The scroll bar shows the colours of the whole capture, so trouble spots stand out.
- Statistics follow the display filter and recalculate when it changes.
- Dark and light themes, profiles, custom columns, marks, comments, time references and Wireshark-compatible colour rules.

## Command line

Most `tshark` options work the same way:

```sh
oxshark -r big.pcapng -Y 'tcp.port == 443 && ip.addr == 10.0.0.5'
oxshark -r a.pcap -T fields -e ip.src -e http.host -E header=y
oxshark -r a.pcap -q -z conv,tcp -z follow,tcp,ascii,0
oxshark -r a.pcap -o tls.keylog_file:keys.log -Y http2
oxshark -i en0 -f 'port 53' -w dns.pcapng -b filesize:10000 -b files:5

oxshark info a.pcap                       # like capinfos
oxshark edit a.pcap out.pcapng --help     # like editcap
oxshark merge -w all.pcapng a.pcap b.pcap # like mergecap
oxshark import dump.txt -w out.pcapng     # like text2pcap
```

## Wireshark parity

Wireshark decodes around 3,000 protocols, built up over more than 25 years. oxshark does not reimplement all of them. It has two engines:

1. **Native.** Fast, needs nothing installed. Covers the protocols below.
2. **Wireshark, if installed.** For a packet, filter field, statistic or file format the native engine does not know, oxshark runs Wireshark's own `sharkd`, `tshark` or `editcap` as a separate program and shows the result. Turn this off with `--engine native` or in Preferences.

| | Native | With Wireshark installed |
|---|---|---|
| Protocols | About 290, 14,400 filter fields | All of Wireshark's |
| Display filters | Full language, native fields | All fields |
| Capture files | pcap, pcapng, snoop; gzip, zstd, lz4 | Everything `editcap` reads |
| Live capture | libpcap/Npcap, monitor mode, several interfaces, ring buffers | Adds extcap (SSH, Cisco, Android and others) |
| TCP analysis, reassembly, follow stream | Yes | |
| Decryption | TLS, DTLS, QUIC with a key log | WPA, IPsec, Kerberos and others that need Wireshark settings |
| Statistics | Hierarchy, conversations, endpoints, I/O graph, lengths, response times, flow graph, TCP graphs, expert, RTP, SIP calls, field counts | Every statistic `sharkd` offers |
| Export | pcap, pcapng, text, JSON, EK, PDML, PSML, CSV, C arrays, HTTP and TFTP objects | |
| Lua dissectors | No | Through Wireshark's own plugin folder |

Native protocols:

- **Link and tunnels:** Ethernet, VLAN, ARP, PPP, LLC, STP, LLDP, CDP, LACP, MPLS, GRE, VXLAN, Geneve, L2TP, GTP, PFCP, CAPWAP, LISP, 802.11, 802.15.4, ZigBee, Bluetooth, USB, CAN
- **Network and routing:** IPv4, IPv6, ICMP, IGMP, TCP, UDP, SCTP, DCCP, OSPF, BGP, IS-IS, EIGRP, RIP, PIM, LDP, RSVP, HSRP, VRRP, BFD
- **Web and security:** HTTP/1, HTTP/2, HTTP/3, gRPC, WebSocket, TLS, DTLS, QUIC, SSH, WireGuard, OpenVPN, IKE, Kerberos, LDAP, RADIUS, DIAMETER, TACACS+
- **Services:** DNS, mDNS, DHCP, NTP, PTP, SNMP, Syslog, sFlow, NetFlow, SMTP, IMAP, POP, FTP, TFTP, Telnet, IRC, XMPP
- **Voice and media:** SIP, SDP, RTP, RTCP, RTSP, MGCP, STUN, RTMP
- **Files and data:** SMB, SMB2, NFS, DCE/RPC, iSCSI, NVMe/TCP, MySQL, PostgreSQL, TDS, TNS, MongoDB, Redis, Cassandra, Kafka, AMQP, NATS, MQTT, CoAP
- **Industrial and vehicles:** Modbus, DNP3, S7comm, IEC 104, GOOSE, OPC UA, PROFINET, EtherCAT, BACnet, EtherNet/IP, KNX, SOME/IP, DoIP

Some of these stop at the outer message: DCE/RPC interfaces, CIP services, RDP channels and USB classes, for example.

### What is missing

- Without Wireshark installed, a protocol outside the list above appears as its nearest known layer.
- The command line decodes natively unless a field, filter or file needs Wireshark. Add `--engine both` to fill in packets it only partly knows, as the app does.
- WPA2, IPsec and Kerberos decryption are not native.
- `sharkd` must read the whole file itself. Above 300,000 packets the app asks before using it.
- Decode-as rules and marks do not carry over to the Wireshark engine.
- RTP audio can be saved as WAV (G.711 only) but not played in the app.
- Bluetooth and 802.11 statistics, SCTP and LTE charts are only available as tables through Wireshark.

### How it is checked

[`tools/compare.py`](tools/compare.py) compares every field of every packet with `tshark`. [`tools/parity.py`](tools/parity.py) compares the Protocol and Info columns.

Over the 2,750 captures in Wireshark's own test suite that `tshark` could finish (272,012 packets), `oxshark` matched `tshark 4.6.7` this often:

| | Protocol | Protocol and Info text |
|---|---|---|
| `--engine native` | 40.3% | 33.5% |
| `--engine both` | 95.4% | 90.3% |

These figures predate a change that makes `both` pass more packets to Wireshark, those of protocols oxshark decodes only in outline. They have not been measured again since.

That suite has a capture for nearly every protocol Wireshark knows, so it is far harder than everyday traffic. About 60 of its files, in formats that are not packet captures, showed nothing in either mode when this was measured. `--engine wireshark` runs `tshark` itself.

Some malformed captures make Wireshark's tools loop and allocate without end. oxshark gives them a deadline and a memory ceiling, a quarter of the machine's memory and at most 8 GB. `OXSHARK_HELPER_SECS` and `OXSHARK_HELPER_MB` change these. The two check scripts run the tools the same way.

## Development

```sh
cargo test -p oxshark-core
cargo run --release -p oxshark-gui -- capture.pcapng
```

`crates/oxshark-core` holds the engine and can be used as a library. [docs/dissectors.md](docs/dissectors.md) shows how to add a protocol, and [CONTRIBUTING.md](CONTRIBUTING.md) the ground rules.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice. The bundled fonts, Inter and JetBrains Mono, use the SIL Open Font License.

oxshark is not affiliated with the Wireshark Foundation. Wireshark is a registered trademark of the Wireshark Foundation. No Wireshark code is included.
