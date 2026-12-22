//! Peer-to-peer and proxy protocols: BitTorrent (peer wire, DHT, uTP), Bitcoin and SOCKS.
use super::common::*;
use super::msg::many;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;
use crate::stream::{Decoder, Frame, FrameCx, Val};

fields! {
    BT_CONT = bytes("bittorrent.continuous_data", "Extended Message");
    DH_IVAL = string("bt-dht.bencoded.int", "Value");
    DH_KEY = string("bt-dht.bencoded.string", "Key");
    DH_VAL = string("bt-dht.bencoded.string", "Value");
    SO_RESULTS5 = uint("socks.results", "Results(V5)").vals(&[(0,"Succeeded"),(1,"General SOCKS server failure"),(2,"Connection not allowed by ruleset"),(3,"Network unreachable"),(4,"Host unreachable"),(5,"Connection refused"),(6,"TTL expired"),(7,"Command not supported"),(8,"Address type not supported")]);
    BC = proto("bitcoin", "Bitcoin protocol", "Bitcoin");
    BC_ADDR = none("bitcoin.addr", "Address message");
    BC_ADDR_ADDRESS = bytes("bitcoin.addr.address", "Address");
    BC_ADDR_COUNT = uint("bitcoin.addr.count", "Count");
    BC_ADDR_COUNT64 = uint("bitcoin.addr.count64", "Count");
    BC_ADDR_TIMESTAMP = time("bitcoin.addr.timestamp", "Address timestamp");
    BC_ADDRESS_ADDRESS = ipv6("bitcoin.address.address", "Node address");
    BC_ADDRESS_PORT = uint("bitcoin.address.port", "Node port");
    BC_ADDRESS_SERVICES = hex("bitcoin.address.services", "Node services", 16);
    BC_ADDRV2 = none("bitcoin.addrv2", "Addrv2 message");
    BC_ADDRV2_ADDRESS_IPV4 = ipv4("bitcoin.addrv2.address.ipv4", "Node address");
    BC_ADDRV2_ADDRESS_IPV6 = ipv6("bitcoin.addrv2.address.ipv6", "Node address");
    BC_ADDRV2_ADDRESS_OTHER = bytes("bitcoin.addrv2.address.other", "Node address");
    BC_ADDRV2_COUNT = uint("bitcoin.addrv2.count", "Count");
    BC_ADDRV2_COUNT64 = uint("bitcoin.addrv2.count64", "Count");
    BC_ADDRV2_ITEM = none("bitcoin.addrv2.item", "Address");
    BC_ADDRV2_NETWORK = uint("bitcoin.addrv2.network", "Node network").vals(&[(1,"IPv4"),(2,"IPv6"),(3,"Tor v2"),(4,"Tor v3"),(5,"I2P"),(6,"CJDNS"),(7,"Yggdrasil")]);
    BC_ADDRV2_PORT = uint("bitcoin.addrv2.port", "Node port");
    BC_ADDRV2_SERVICES = hex("bitcoin.addrv2.services", "Node services", 16);
    BC_ADDRV2_TIMESTAMP = time("bitcoin.addrv2.timestamp", "Timestamp");
    BC_BLOCK = none("bitcoin.block", "Block message");
    BC_BLOCK_BITS = hex("bitcoin.block.bits", "Bits", 8);
    BC_BLOCK_MERKLE_ROOT = bytes("bitcoin.block.merkle_root", "Merkle root");
    BC_BLOCK_NONCE = hex("bitcoin.block.nonce", "Nonce", 8);
    BC_BLOCK_NUM_TRANSACTIONS = uint("bitcoin.block.num_transactions", "Number of transactions");
    BC_BLOCK_NUM_TRANSACTIONS64 = uint("bitcoin.block.num_transactions64", "Number of transactions");
    BC_BLOCK_PREV_BLOCK = bytes("bitcoin.block.prev_block", "Previous block");
    BC_BLOCK_TIMESTAMP = time("bitcoin.block.timestamp", "Block timestamp");
    BC_BLOCK_VERSION = uint("bitcoin.block.version", "Block version");
    BC_CHECKSUM = hex("bitcoin.checksum", "Payload checksum", 8);
    BC_COMMAND = string("bitcoin.command", "Command name");
    BC_COMMAND_UNKNOWN = none("bitcoin.command.unknown", "Unknown command");
    BC_DATA_COUNT = uint("bitcoin.data.count", "Count");
    BC_DATA_COUNT64 = uint("bitcoin.data.count64", "Count");
    BC_DATA_VALUE = bytes("bitcoin.data.value", "Data");
    BC_FEEFILTER = none("bitcoin.feefilter", "Feefilter message");
    BC_FEEFILTER_VALUE = uint("bitcoin.feefilter.value", "Minimal fee");
    BC_FILTERADD = none("bitcoin.filteradd", "Filteradd message");
    BC_FILTERADD_DATA = none("bitcoin.filteradd.data", "Data");
    BC_FILTERLOAD = none("bitcoin.filterload", "Filterload message");
    BC_FILTERLOAD_FILTER = none("bitcoin.filterload.filter", "Filter");
    BC_FILTERLOAD_NFLAGS = hex("bitcoin.filterload.nflags", "nFlags", 2).vals(&[(0,"BLOOM_UPDATE_NONE"),(1,"BLOOM_UPDATE_ALL"),(2,"BLOOM_UPDATE_P2PUBKEY_ONLY")]);
    BC_FILTERLOAD_NHASHFUNC = uint("bitcoin.filterload.nhashfunc", "nHashFunc");
    BC_FILTERLOAD_NTWEAK = hex("bitcoin.filterload.ntweak", "nTweak", 8);
    BC_GETBLOCKS = none("bitcoin.getblocks", "Getdata message");
    BC_GETBLOCKS_COUNT = uint("bitcoin.getblocks.count", "Count");
    BC_GETBLOCKS_COUNT64 = uint("bitcoin.getblocks.count64", "Count");
    BC_GETBLOCKS_HASH_START = bytes("bitcoin.getblocks.hash_start", "Starting hash");
    BC_GETBLOCKS_HASH_STOP = bytes("bitcoin.getblocks.hash_stop", "Stopping hash");
    BC_GETDATA = none("bitcoin.getdata", "Getdata message");
    BC_GETDATA_COUNT = uint("bitcoin.getdata.count", "Count");
    BC_GETDATA_COUNT64 = uint("bitcoin.getdata.count64", "Count");
    BC_GETDATA_HASH = bytes("bitcoin.getdata.hash", "Data hash");
    BC_GETDATA_TYPE = uint("bitcoin.getdata.type", "Type").vals(&[(0,"ERROR"),(1,"MSG_TX"),(2,"MSG_BLOCK"),(3,"MSG_FILTERED_BLOCK"),(4,"MSG_CMPCT_BLOCK"),(5,"MSG_WTX"),(0x40000001,"MSG_WITNESS_TX"),(0x40000002,"MSG_WITNESS_BLOCK"),(0x40000003,"MSG_FILTERED_WITNESS_BLOCK")]);
    BC_GETHEADERS = none("bitcoin.getheaders", "Getheaders message");
    BC_GETHEADERS_COUNT = uint("bitcoin.getheaders.count", "Count");
    BC_GETHEADERS_COUNT64 = uint("bitcoin.getheaders.count64", "Count");
    BC_GETHEADERS_HASH_START = bytes("bitcoin.getheaders.hash_start", "Starting hash");
    BC_GETHEADERS_HASH_STOP = bytes("bitcoin.getheaders.hash_stop", "Stopping hash");
    BC_HEADERS = none("bitcoin.headers", "Headers message");
    BC_HEADERS_BITS = hex("bitcoin.headers.bits", "Bits", 8);
    BC_HEADERS_COUNT = uint("bitcoin.headers.count", "Count");
    BC_HEADERS_COUNT64 = uint("bitcoin.headers.count64", "Count");
    BC_HEADERS_MERKLE_ROOT = bytes("bitcoin.headers.merkle_root", "Merkle root");
    BC_HEADERS_NONCE = hex("bitcoin.headers.nonce", "Nonce", 8);
    BC_HEADERS_PREV_BLOCK = bytes("bitcoin.headers.prev_block", "Previous block");
    BC_HEADERS_TIMESTAMP = time("bitcoin.headers.timestamp", "Block timestamp");
    BC_HEADERS_VERSION = uint("bitcoin.headers.version", "Protocol version");
    BC_INV = none("bitcoin.inv", "Inventory message");
    BC_INV_COUNT = uint("bitcoin.inv.count", "Count");
    BC_INV_COUNT64 = uint("bitcoin.inv.count64", "Count");
    BC_INV_HASH = bytes("bitcoin.inv.hash", "Data hash");
    BC_INV_TYPE = uint("bitcoin.inv.type", "Type").vals(&[(0,"ERROR"),(1,"MSG_TX"),(2,"MSG_BLOCK"),(3,"MSG_FILTERED_BLOCK"),(4,"MSG_CMPCT_BLOCK"),(5,"MSG_WTX"),(0x40000001,"MSG_WITNESS_TX"),(0x40000002,"MSG_WITNESS_BLOCK"),(0x40000003,"MSG_FILTERED_WITNESS_BLOCK")]);
    BC_LENGTH = uint("bitcoin.length", "Payload Length");
    BC_MAGIC = hex("bitcoin.magic", "Packet magic", 8);
    BC_MERKLEBLOCK = none("bitcoin.merkleblock", "Merkleblock message");
    BC_MERKLEBLOCK_BITS = hex("bitcoin.merkleblock.bits", "Bits", 8);
    BC_MERKLEBLOCK_FLAGS_COUNT = uint("bitcoin.merkleblock.flags.count", "Size");
    BC_MERKLEBLOCK_FLAGS_COUNT64 = uint("bitcoin.merkleblock.flags.count64", "Size");
    BC_MERKLEBLOCK_FLAGS_DATA = bytes("bitcoin.merkleblock.flags.data", "Data");
    BC_MERKLEBLOCK_HASHES_COUNT = uint("bitcoin.merkleblock.hashes.count", "Count");
    BC_MERKLEBLOCK_HASHES_COUNT64 = uint("bitcoin.merkleblock.hashes.count64", "Count");
    BC_MERKLEBLOCK_HASHES_HASH = bytes("bitcoin.merkleblock.hashes.hash", "Hash");
    BC_MERKLEBLOCK_MERKLE_ROOT = bytes("bitcoin.merkleblock.merkle_root", "Merkle root");
    BC_MERKLEBLOCK_NONCE = hex("bitcoin.merkleblock.nonce", "Nonce", 8);
    BC_MERKLEBLOCK_NUM_TRANSACTIONS = uint("bitcoin.merkleblock.num_transactions", "Number of transactions");
    BC_MERKLEBLOCK_PREV_BLOCK = bytes("bitcoin.merkleblock.prev_block", "Previous block");
    BC_MERKLEBLOCK_TIMESTAMP = time("bitcoin.merkleblock.timestamp", "Block timestamp");
    BC_MERKLEBLOCK_VERSION = uint("bitcoin.merkleblock.version", "Block version");
    BC_NOTFOUND = none("bitcoin.notfound", "Getdata message");
    BC_NOTFOUND_COUNT = uint("bitcoin.notfound.count", "Count");
    BC_NOTFOUND_COUNT64 = uint("bitcoin.notfound.count64", "Count");
    BC_NOTFOUND_HASH = bytes("bitcoin.notfound.hash", "Data hash");
    BC_NOTFOUND_TYPE = uint("bitcoin.notfound.type", "Type").vals(&[(0,"ERROR"),(1,"MSG_TX"),(2,"MSG_BLOCK"),(3,"MSG_FILTERED_BLOCK"),(4,"MSG_CMPCT_BLOCK"),(5,"MSG_WTX"),(0x40000001,"MSG_WITNESS_TX"),(0x40000002,"MSG_WITNESS_BLOCK"),(0x40000003,"MSG_FILTERED_WITNESS_BLOCK")]);
    BC_PING = none("bitcoin.ping", "Ping message");
    BC_PING_NONCE = hex("bitcoin.ping.nonce", "Random nonce", 16);
    BC_PONG = none("bitcoin.pong", "Pong message");
    BC_PONG_NONCE = hex("bitcoin.pong.nonce", "Random nonce", 16);
    BC_REJECT = none("bitcoin.reject", "Reject message");
    BC_REJECT_CCODE = hex("bitcoin.reject.ccode", "CCode", 2).vals(&[(1,"REJECT_MALFORMED"),(0x10,"REJECT_INVALID"),(0x11,"REJECT_OBSOLETE"),(0x12,"REJECT_DUPLICATE"),(0x40,"REJECT_NONSTANDARD"),(0x41,"REJECT_DUST"),(0x42,"REJECT_INSUFFICIENTFEE"),(0x43,"REJECT_CHECKPOINT")]);
    BC_REJECT_DATA = bytes("bitcoin.reject.data", "Data");
    BC_REJECT_MESSAGE = none("bitcoin.reject.message", "Message rejected");
    BC_REJECT_REASON = none("bitcoin.reject.reason", "Reason");
    BC_SENDCMPCT = none("bitcoin.sendcmpct", "Sendcmpct message");
    BC_SENDCMPCT_ANNOUNCE = boolean("bitcoin.sendcmpct.announce", "Announce");
    BC_SENDCMPCT_VERSION = uint("bitcoin.sendcmpct.version", "Version");
    BC_SERVICES_BLOOM = boolean("bitcoin.services.bloom", "Bloom filter node");
    BC_SERVICES_COMPACTFILTERS = boolean("bitcoin.services.compactfilters", "Compact filters node");
    BC_SERVICES_GETUTXO = boolean("bitcoin.services.getutxo", "Getutxo node");
    BC_SERVICES_NETWORK = boolean("bitcoin.services.network", "Network node");
    BC_SERVICES_NETWORKLIMITED = boolean("bitcoin.services.networklimited", "Limited network node");
    BC_SERVICES_P2PV2 = boolean("bitcoin.services.p2pv2", "Version 2 P2P node");
    BC_SERVICES_WITNESS = boolean("bitcoin.services.witness", "Witness node");
    BC_SERVICES_XTHIN = boolean("bitcoin.services.xthin", "Xtreme Thinblocks node");
    BC_STRING_COUNT = uint("bitcoin.string.count", "Count");
    BC_STRING_COUNT64 = uint("bitcoin.string.count64", "Count");
    BC_STRING_VALUE = string("bitcoin.string.value", "String value");
    BC_TX = none("bitcoin.tx", "Tx message");
    BC_TX_FLAG = bytes("bitcoin.tx.flag", "Flag");
    BC_TX_IN = none("bitcoin.tx.in", "Transaction input");
    BC_TX_IN_PREV_OUTPUT = none("bitcoin.tx.in.prev_output", "Previous output");
    BC_TX_IN_PREV_OUTPUT_HASH = bytes("bitcoin.tx.in.prev_output.hash", "Hash");
    BC_TX_IN_PREV_OUTPUT_INDEX = uint("bitcoin.tx.in.prev_output.index", "Index");
    BC_TX_IN_SCRIPT_LENGTH = uint("bitcoin.tx.in.script_length", "Script Length");
    BC_TX_IN_SCRIPT_LENGTH64 = uint("bitcoin.tx.in.script_length64", "Script Length");
    BC_TX_IN_SEQ = uint("bitcoin.tx.in.seq", "Sequence");
    BC_TX_IN_SIG_SCRIPT = bytes("bitcoin.tx.in.sig_script", "Signature script");
    BC_TX_INPUT_COUNT = uint("bitcoin.tx.input_count", "Input Count");
    BC_TX_INPUT_COUNT64 = uint("bitcoin.tx.input_count64", "Input Count");
    BC_TX_LOCK_TIME = uint("bitcoin.tx.lock_time", "Block lock time or block ID");
    BC_TX_OUT = none("bitcoin.tx.out", "Transaction output");
    BC_TX_OUT_SCRIPT = bytes("bitcoin.tx.out.script", "Script");
    BC_TX_OUT_SCRIPT_LENGTH = uint("bitcoin.tx.out.script_length", "Script Length");
    BC_TX_OUT_SCRIPT_LENGTH64 = uint("bitcoin.tx.out.script_length64", "Script Length");
    BC_TX_OUT_VALUE = uint("bitcoin.tx.out.value", "Value");
    BC_TX_OUTPUT_COUNT = uint("bitcoin.tx.output_count", "Output Count");
    BC_TX_OUTPUT_COUNT64 = uint("bitcoin.tx.output_count64", "Output Count");
    BC_TX_VERSION = uint("bitcoin.tx.version", "Transaction version");
    BC_TX_WITNESS = none("bitcoin.tx.witness", "Transaction witness");
    BC_TX_WITNESS_COMPONENT = none("bitcoin.tx.witness.component", "Witness component");
    BC_TX_WITNESS_COMPONENT_DATA = bytes("bitcoin.tx.witness.component.data", "Data");
    BC_TX_WITNESS_COMPONENT_LENGTH = uint("bitcoin.tx.witness.component.length", "Length");
    BC_TX_WITNESS_COMPONENT_LENGTH64 = uint("bitcoin.tx.witness.component.length64", "Length");
    BC_TX_WITNESS_COMPONENT_COUNT = uint("bitcoin.tx.witness.component_count", "Number of components");
    BC_TX_WITNESS_COMPONENT_COUNT64 = uint("bitcoin.tx.witness.component_count64", "Number of components");
    BC_VERSION = none("bitcoin.version", "Version message");
    BC_VERSION_ADDR_ME = none("bitcoin.version.addr_me", "Address of emitting node");
    BC_VERSION_ADDR_YOU = none("bitcoin.version.addr_you", "Address as receiving node");
    BC_VERSION_NONCE = hex("bitcoin.version.nonce", "Random nonce", 16);
    BC_VERSION_RELAY = uint("bitcoin.version.relay", "Relay flag");
    BC_VERSION_SERVICES = hex("bitcoin.version.services", "Node services", 16);
    BC_VERSION_START_HEIGHT = uint("bitcoin.version.start_height", "Block start height");
    BC_VERSION_TIMESTAMP = time("bitcoin.version.timestamp", "Node timestamp");
    BC_VERSION_USER_AGENT = none("bitcoin.version.user_agent", "User agent");
    BC_VERSION_VERSION = uint("bitcoin.version.version", "Protocol version");
    BT = proto("bittorrent", "BitTorrent", "BitTorrent");
    BT_AZUREUS_MSG = none("bittorrent.azureus_msg", "Azureus Message");
    BT_EXTENDED = bytes("bittorrent.extended", "Extended Message");
    BT_EXTENDED_ID = uint("bittorrent.extended.id", "Extended Message ID");
    BT_INFO_HASH = bytes("bittorrent.info_hash", "SHA1 Hash of info dictionary");
    BT_MSG = none("bittorrent.msg", "Message");
    BT_MSG_AZTYPE = string("bittorrent.msg.aztype", "Message Type");
    BT_MSG_BITFIELD = bytes("bittorrent.msg.bitfield", "Bitfield data");
    BT_MSG_LENGTH = uint("bittorrent.msg.length", "Message Length");
    BT_MSG_PRIO = uint("bittorrent.msg.prio", "Message Priority").vals(&[(0,"Low"),(1,"Normal"),(2,"High")]);
    BT_MSG_TYPE = uint("bittorrent.msg.type", "Message Type").vals(&[(0,"Choke"),(1,"Unchoke"),(2,"Interested"),(3,"Not Interested"),(4,"Have"),(5,"Bitfield"),(6,"Request"),(7,"Piece"),(8,"Cancel"),(9,"Port"),(13,"Suggest Piece"),(14,"Have All"),(15,"Have None"),(16,"Reject Request"),(17,"Allowed Fast"),(20,"Extended"),(21,"Hash Request"),(22,"Hashes"),(23,"Hash Reject")]);
    BT_MSG_TYPELEN = uint("bittorrent.msg.typelen", "Message Type Length");
    BT_PEER_ID = bytes("bittorrent.peer_id", "Peer ID");
    BT_PIECE_BEGIN = hex("bittorrent.piece.begin", "Begin offset of piece", 8);
    BT_PIECE_DATA = bytes("bittorrent.piece.data", "Data in a piece");
    BT_PIECE_INDEX = hex("bittorrent.piece.index", "Piece index", 8);
    BT_PIECE_LENGTH = hex("bittorrent.piece.length", "Piece Length", 8);
    BT_PORT = uint("bittorrent.port", "Port");
    BT_PROTOCOL_NAME = string("bittorrent.protocol.name", "Protocol Name");
    BT_PROTOCOL_NAME_LENGTH = uint("bittorrent.protocol.name.length", "Protocol Name Length");
    BT_RESERVED = bytes("bittorrent.reserved", "Reserved Extension Bytes");
    DH = proto("bt-dht", "BitTorrent DHT Protocol", "BT-DHT");
    DH_BENCODED_DICT = none("bt-dht.bencoded.dict", "Dictionary");
    DH_BENCODED_DICT_ENTRY = none("bt-dht.bencoded.dict_entry", "Dictionary Entry");
    DH_BENCODED_INT = string("bt-dht.bencoded.int", "Int");
    DH_BENCODED_LIST = none("bt-dht.bencoded.list", "List");
    DH_BENCODED_LIST_TERMINATOR = string("bt-dht.bencoded.list.terminator", "Terminator");
    DH_BENCODED_STRING = string("bt-dht.bencoded.string", "String");
    DH_ERROR = none("bt-dht.error", "Error");
    DH_ID = bytes("bt-dht.id", "ID");
    DH_IP = ipv4("bt-dht.ip", "IP");
    DH_IP6 = ipv6("bt-dht.ip6", "IP");
    DH_NODE = none("bt-dht.node", "Node");
    DH_NODES = none("bt-dht.nodes", "Nodes");
    DH_PEER = none("bt-dht.peer", "Peer");
    DH_PEERS = none("bt-dht.peers", "Peers");
    DH_PORT = uint("bt-dht.port", "Port");
    DH_TRUNCATED_DATA = bytes("bt-dht.truncated_data", "Truncated data");
    UT = proto("bt-utp", "uTorrent Transport Protocol", "BT-uTP");
    UT_ACK_NR = uint("bt-utp.ack_nr", "ACK number");
    UT_CONNECTION_ID = uint("bt-utp.connection_id", "Connection ID");
    UT_DATA = bytes("bt-utp.data", "Data");
    UT_EXTENSION = none("bt-utp.extension", "Extension");
    UT_EXTENSION_BITMASK = bytes("bt-utp.extension_bitmask", "Extension Bitmask");
    UT_EXTENSION_CLOSE_REASON = uint("bt-utp.extension_close_reason", "Close Reason");
    UT_EXTENSION_LEN = uint("bt-utp.extension_len", "Extension Length");
    UT_EXTENSION_UNKNOWN = bytes("bt-utp.extension_unknown", "Extension Unknown");
    UT_LEN = uint("bt-utp.len", "uTP Segment Len");
    UT_NEXT_EXTENSION_TYPE = uint("bt-utp.next_extension_type", "Next Extension Type").vals(&[(0,"No Extension"),(1,"Selective ACK"),(2,"Extension bits"),(3,"Close reason")]);
    UT_SEQ_NR = uint("bt-utp.seq_nr", "Sequence number");
    UT_TIMESTAMP_DIFF_US = uint("bt-utp.timestamp_diff_us", "Timestamp Difference Microseconds");
    UT_TIMESTAMP_US = uint("bt-utp.timestamp_us", "Timestamp Microseconds");
    UT_TYPE = uint("bt-utp.type", "Type").vals(&[(0,"Data"),(1,"Fin"),(2,"State"),(3,"Reset"),(4,"Syn")]);
    UT_VER = uint("bt-utp.ver", "Version");
    UT_WND_SIZE = uint("bt-utp.wnd_size", "Window Size");
    SO = proto("socks", "Socks Protocol", "Socks");
    SO_ADDRESS_TYPE = uint("socks.address_type", "Address Type").vals(&[(1,"IPv4"),(3,"Domain Name"),(4,"IPv6")]);
    SO_AUTH_ACCEPTED_METHOD = uint("socks.auth_accepted_method", "Accepted Auth Method");
    SO_AUTH_METHOD = uint("socks.auth_method", "Method");
    SO_AUTH_METHOD_COUNT = uint("socks.auth_method_count", "Authentication Method Count");
    SO_AUTH_STATUS = uint("socks.auth_status", "Status");
    SO_COMMAND = uint("socks.command", "Command").vals(&[(1,"Connect"),(2,"Bind"),(3,"UdpAssociate"),(0x80,"Ping"),(0x81,"Traceroute")]);
    SO_DST = ipv4("socks.dst", "Remote Address");
    SO_DSTV6 = ipv6("socks.dstV6", "Remote Address(ipv6)");
    SO_DSTPORT = uint("socks.dstport", "Remote Port");
    SO_GSSAPI_COMMAND = uint("socks.gssapi.command", "SOCKS/GSSAPI command").vals(&[(1,"Authentication"),(2,"Security layer negotiation"),(3,"Encapsulated user data"),(255,"Failure")]);
    SO_GSSAPI_DATA = bytes("socks.gssapi.data", "GSSAPI data");
    SO_GSSAPI_LENGTH = uint("socks.gssapi.length", "SOCKS/GSSAPI data length");
    SO_PASSWORD = string("socks.password", "Password");
    SO_PORT = uint("socks.port", "Port");
    SO_REMOTE_NAME = string("socks.remote_name", "Remote name");
    SO_RESERVED = uint("socks.reserved", "Reserved");
    SO_RESULTS = uint("socks.results", "Results(V4)").vals(&[(90,"Granted"),(91,"Rejected or Failed"),(92,"Rejected because SOCKS server cannot connect to identd on the client"),(93,"Rejected because the client program and identd report different user-ids")]);
    SO_SUBNEGOTIATION_VERSION = uint("socks.subnegotiation_version", "Subnegotiation Version");
    SO_USERNAME = string("socks.username", "User name");
    SO_V4A_DNS_NAME = string("socks.v4a_dns_name", "SOCKS v4a Remote Domain Name");
    SO_VERSION = uint("socks.version", "Version");
}
static SO_K: Field = uint("socks.x.kind", "");
static SO_V: Field = uint("socks.x.version", "");
static SO_C: Field = uint("socks.x.command", "");
static SO_P: Field = uint("socks.x.port", "");

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&BT, bittorrent).on(&[HeurTcp]).heur(|d| d.starts_with(b"\x13BitTorrent protocol")).decoder(|| Box::new(Bt::default())),
    Dissector::new(&DH, dht).on(&[HeurUdp]).heur(|d| d.len() > 12 && d.starts_with(b"d") && d.ends_with(b"e") && matches!(d.get(1..5), Some(b"1:ad" | b"1:rd" | b"1:el" | b"2:ip" | b"1:q4" | b"1:y1")) && d.windows(5).any(|w| matches!(w, b"1:y1:"))),
    // A connection opens with ST_SYN, sequence number 1 and nothing acknowledged.
    Dissector::new(&UT, utp).on(&[HeurUdp]).heur(|d| d.len() >= 20 && d.len() < 40 && d[0] == 0x41 && d[1] < 3 && d[16..20] == [0, 1, 0, 0] && (d[1] != 0 || d.len() == 20)),
    Dissector::new(&BC, bitcoin).on(&[On(Tcp, 8333), On(Tcp, 18333), HeurTcp]).heur(|d| d.len() >= 24 && bc_magic(d) && d[4].is_ascii_lowercase()).frame(|d| many(d, |d| if d.len() < 24 { None } else if !bc_magic(d) { Some(0) } else { le32(d, 16).map(|n| if n > 1 << 25 { 0 } else { n as usize + 24 }) })),
    Dissector::new(&SO, socks).on(&[On(Tcp, 1080)]).heur(|d| matches!(d[0], 4 | 5)).decoder(|| Box::new(Socks::default())),
    Dissector::new(&SO, socks).on(&[HeurTcp]).heur(|d| d.len() >= 3 && d[0] == 5 && matches!(d[1], 1..=4) && d.len() == d[1] as usize + 2 && d[2..].iter().all(|m| *m < 3) && d[2..].windows(2).all(|w| w[0] < w[1])).decoder(|| Box::new(Socks::default())),
] };

// ---- BitTorrent ----
#[derive(Default)]
struct Bt { up: [bool; 2] }
impl Decoder for Bt {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame { let i = cx.dir as usize & 1; if !self.up[i] { if d[0] != 19 { return Frame::Pdu(d.len()); } if d.len() < 68 { return Frame::Need(68); } self.up[i] = true; return Frame::Pdu(68); } many(d, bt_one) }
}
/// Size of a peer message; everything left if it isn't one.
fn bt_one(d: &[u8]) -> Option<usize> {
    let n = be32(d, 0)? as usize; if n == 0 { return Some(4); } let Some(t) = d.get(4) else { return None };
    let ok = match *t { 0..=3 | 14 | 15 => n == 1, 4 | 13 | 17 => n == 5, 6 | 8 | 16 => n == 13, 9 => n == 3, 5 | 20 => n > 1 && n < 1 << 24, 7 => n > 9 && n <= 0x4009, 21..=23 => n >= 49 && n < 1 << 20, _ => false };
    if ok { return Some(n + 4); } // Azureus messages carry their type as text
    if azureus(d) { return Some(n + 4); } Some(d.len())
}
fn azureus(d: &[u8]) -> bool { let (Some(n), Some(k)) = (be32(d, 0), be32(d, 4)) else { return false }; n < 1 << 24 && (4..32).contains(&k) && d.get(8..8 + k as usize).is_some_and(|s| s.iter().all(|c| c.is_ascii_uppercase() || *c == b'_')) }
fn bittorrent<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, "");
    if b.d.starts_with(b"\x13BitTorrent protocol") && b.len() >= 68 { cx.layer(&BT, b, 68); info!(cx, "Handshake  "); cx.be(&BT_PROTOCOL_NAME_LENGTH, b, 0, 1)?; cx.str(&BT_PROTOCOL_NAME, b, 1, 19)?; cx.bytes(&BT_RESERVED, b, 20, 8)?; cx.bytes(&BT_INFO_HASH, b, 28, 20)?; cx.bytes(&BT_PEER_ID, b, 48, 20)?; return Ok(()); }
    let mut o = 0; while o < b.len() { let n = bt_one(&b.d[o..]).unwrap_or(b.len() - o).min(b.len() - o); let p = b.sub(o, n); cx.layer(&BT, p, n); bt_msg(cx, p)?; o += n; } Ok(())
}
fn bt_msg<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    if b.len() < 4 { info_add!(cx, "Continuation data  "); cx.bytes(&BT_CONT, b, 0, b.len())?; return Ok(()); }
    let n = b.be32(0)? as usize; if n == 0 && b.len() == 4 { info_add!(cx, "KeepAlive  "); let k = cx.add(&BT_MSG, b, 0, 4, Value::None); label!(cx, k, "Message: Len:0, KeepAlive"); cx.open(); cx.be(&BT_MSG_LENGTH, b, 0, 4)?; cx.close(); return Ok(()); }
    let t = b.u8(4)?; let nm = BT_MSG_TYPE.lookup(t as u64);
    let (Some(nm), true) = (nm, bt_one(b.d) == Some(n + 4) && n + 4 == b.len() && !azureus(b.d)) else {
        if azureus(b.d) { let k = b.be32(4)? as usize; let l = cx.add(&BT_AZUREUS_MSG, b, 0, n + 4, Value::None); cx.open(); cx.be(&BT_MSG_LENGTH, b, 0, 4)?; cx.be(&BT_MSG_TYPELEN, b, 4, 4)?; let s = cx.str(&BT_MSG_AZTYPE, b, 8, k)?; cx.be(&BT_MSG_PRIO, b, 8 + k, 1)?; cx.close();
            let s = match s { "AZ_HANDSHAKE" => "Azureus Handshake", "AZ_PEER_EXCHANGE" => "Azureus Peer Exchange", "BT_HANDSHAKE" => "Azureus BitTorrent Handshake", "BT_KEEP_ALIVE" => "Keepalive", s => s }; label!(cx, l, "Azureus Message: Len {n}, {s}"); info_add!(cx, "{s}  "); return Ok(()); }
        info_add!(cx, "Continuation data  "); cx.bytes(&BT_CONT, b, 0, b.len())?; return Ok(());
    };
    let l = cx.add(&BT_MSG, b, 0, n + 4, Value::None); label!(cx, l, "Message: Len:{n}, {nm}"); info_add!(cx, "{nm}"); cx.open(); cx.be(&BT_MSG_LENGTH, b, 0, 4)?; cx.be(&BT_MSG_TYPE, b, 4, 1)?;
    match t {
        4 | 13 | 17 => { let i = cx.be(&BT_PIECE_INDEX, b, 5, 4)?; info_add!(cx, ", Piece (Idx:0x{i:x})"); append!(cx, l, ", Piece (Idx:0x{i:x})"); }
        6 | 8 | 16 => { let i = cx.be(&BT_PIECE_INDEX, b, 5, 4)?; let a = cx.be(&BT_PIECE_BEGIN, b, 9, 4)?; let z = cx.be(&BT_PIECE_LENGTH, b, 13, 4)?; info_add!(cx, ", Piece (Idx:0x{i:x},Begin:0x{a:x},Len:0x{z:x})"); append!(cx, l, ", Piece (Idx:0x{i:x},Begin:0x{a:x},Len:0x{z:x})"); }
        7 => { let i = cx.be(&BT_PIECE_INDEX, b, 5, 4)?; let a = cx.be(&BT_PIECE_BEGIN, b, 9, 4)?; let z = n - 9; info_add!(cx, ", Idx:0x{i:x},Begin:0x{a:x},Len:0x{z:x}"); append!(cx, l, ", Idx:0x{i:x},Begin:0x{a:x},Len:0x{z:x}"); cx.bytes(&BT_PIECE_DATA, b, 13, z)?; }
        5 => { let z = n - 1; info_add!(cx, ", Len:0x{z:x}"); append!(cx, l, ", Len:0x{z:x}"); cx.bytes(&BT_MSG_BITFIELD, b, 5, z)?; }
        9 => { cx.be(&BT_PORT, b, 5, 2)?; }
        20 => { let id = cx.be(&BT_EXTENDED_ID, b, 5, 1)?; if n > 2 { let p = b.at(6); if id == 0 { text!(cx, p, 0, p.len(), "Dictionary"); cx.open(); bencode(cx, p, 0, 0)?; cx.close(); } else { cx.bytes(&BT_EXTENDED, p, 0, p.len())?; } } }
        _ => {}
    }
    cx.close(); info_add!(cx, "  "); Ok(())
}
/// Byte string at `o`: its bytes' offset, its length and the offset after it.
fn bstr(b: Buf, o: usize) -> R<(usize, usize)> { let c = b.find(o, b':').filter(|c| *c - o < 9 && *c > o).ok_or(Short)?; let n = std::str::from_utf8(b.bytes(o, c - o)?).ok().and_then(|s| s.parse::<usize>().ok()).ok_or(Short)?; b.bytes(c + 1, n)?; Ok((c + 1, n)) }
fn btext(s: &[u8]) -> String { if s.iter().all(|c| (0x20..0x7f).contains(c)) { String::from_utf8_lossy(s).into_owned() } else { s.iter().take(64).map(|c| format!("{c:02x}")).collect() } }
/// Any bencoded value, as plain text nodes.
fn bencode<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize) -> R<usize> {
    if d > 32 { return Err(Short); }
    Ok(match b.u8(o)? {
        b'i' => { let e = b.find(o, b'e').ok_or(Short)?; text!(cx, b, o, e + 1 - o, "Integer: {}", String::from_utf8_lossy(&b.d[o + 1..e])); e + 1 }
        b'l' => { let k = text!(cx, b, o, 0, "List"); cx.open(); let mut p = o + 1; while b.u8(p)? != b'e' { p = bencode(cx, b, p, d + 1)?; } cx.close(); cx.set_len(k, p + 1 - o); p + 1 }
        b'd' => {
            let mut p = o + 1;
            while b.u8(p)? != b'e' { let (s, n) = bstr(b, p)?; let v = s + n; let val = match b.u8(v)? { b'i' => b.find(v, b'e').map(|e| btext(&b.d[v + 1..e])), b'0'..=b'9' => bstr(b, v).ok().map(|(s, n)| btext(&b.d[s..s + n])), _ => None }; let key = btext(b.bytes(s, n)?); let k = text!(cx, b, p, 0, "Entry Key: {key}"); if let Some(v) = val { append!(cx, k, "  Value: {v}"); } cx.open(); let e = bencode(cx, b, v, d + 1)?; cx.close(); cx.set_len(k, e - p); p = e; } p + 1
        }
        _ => { let (s, n) = bstr(b, o)?; text!(cx, b, o, s + n - o, "String: {}", btext(b.bytes(s, n)?)); s + n }
    })
}

// ---- DHT ----
fn dht<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&DH, b, b.len()); info!(cx, "BitTorrent DHT Protocol"); let mut m = (String::new(), String::new()); let r = dht_dict(cx, b, 0, 0, &mut m); info!(cx, "{}{}", m.0, m.1); r.map(|_| ())
}
const HEXKEYS: [&str; 6] = ["id", "target", "info_hash", "token", "t", "v"];
fn dht_dict<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize, m: &mut (String, String)) -> R<usize> {
    if d > 16 { return Err(Short); } let mut p = o + 1;
    while b.u8(p)? != b'e' {
        let (ks, kn) = bstr(b, p)?; let key = btext(b.bytes(ks, kn)?); let v = ks + kn; let nm = if d == 0 { match key.as_str() { "a" => "Request arguments", "q" => "Request type", "t" => "Transaction ID", "v" => "Version", "y" => "Message type", "r" => "Response values", "e" => "Error", k => k } } else { &key };
        let l = cx.add(&DH_BENCODED_DICT_ENTRY, b, p, 0, Value::None); cx.open(); cx.add_str(&DH_KEY, b, p, v - p, &key);
        let e = match b.u8(v)? {
            b'd' => { label!(cx, l, "{nm}: Dictionary..."); let k = cx.add(&DH_BENCODED_DICT, b, v, 0, Value::None); label!(cx, k, "Value: Dictionary..."); cx.open(); let e = dht_dict(cx, b, v, d + 1, m)?; cx.close(); cx.set_len(k, e - v); e }
            b'l' if key == "values" => {
                let (mut q, mut n) = (v + 1, 0); let k = cx.add(&DH_PEERS, b, v, 0, Value::None); cx.open(); let mut odd = vec![];
                while b.u8(q)? != b'e' { let (s, z) = bstr(b, q)?; if matches!(z, 6 | 18) { n += 1; let t = addr(b, s, z)?; let k = cx.add(&DH_PEER, b, q, s + z - q, Value::None); label!(cx, k, "Peer {n} ({}/Port: {t})", if z == 6 { "IP" } else { "IPv6" }); cx.open(); dht_addr(cx, b, s, z)?; cx.close(); } else { odd.push((s, z)); } q = s + z; }
                cx.str(&DH_BENCODED_LIST_TERMINATOR, b, q, 1)?; cx.close(); for (s, z) in odd { cx.bytes(&DH_TRUNCATED_DATA, b, s, z)?; } label!(cx, k, "Value: {n} peers"); cx.set_len(k, q + 1 - v); label!(cx, l, "{nm}: {n} peers"); m.1 += &format!(" Peers={n}"); q + 1
            }
            b'l' if d == 0 && key == "e" => {
                let k = cx.add(&DH_ERROR, b, v, 0, Value::None); cx.open(); let e = b.find(v, b'e').ok_or(Short)?; let id = btext(b.bytes(v + 2, e.saturating_sub(v + 2))?); let n = cx.add_str(&DH_BENCODED_INT, b, v + 1, e - v, &id); label!(cx, n, "Error ID: {id}"); let (s, z) = bstr(b, e + 1)?; let t = btext(b.bytes(s, z)?); let n = cx.add_str(&DH_BENCODED_STRING, b, e + 1, s + z - e - 1, &t); label!(cx, n, "Error Message: {t}");
                let q = s + z; if b.u8(q)? != b'e' { return Err(Short); } cx.str(&DH_BENCODED_LIST_TERMINATOR, b, q, 1)?; cx.close(); label!(cx, k, "Value: error {id}, {t}"); label!(cx, l, "{nm}: error {id}, {t}"); cx.set_len(k, q + 1 - v); m.1 += &format!(" No={id} Msg={t}"); q + 1
            }
            b'l' => { label!(cx, l, "{nm}: List..."); let k = cx.add(&DH_BENCODED_LIST, b, v, 0, Value::None); label!(cx, k, "Value: list..."); cx.open(); let e = dht_list(cx, b, v, d + 1, m)?; cx.close(); cx.set_len(k, e - v); e }
            b'i' => { let e = b.find(v, b'e').ok_or(Short)?; let s = btext(b.bytes(v + 1, e - v - 1)?); label!(cx, l, "{nm}: {s}"); cx.add_str(&DH_IVAL, b, v, e + 1 - v, &s); e + 1 }
            _ => {
                let (s, n) = bstr(b, v)?; let raw = b.bytes(s, n)?; let sz = match key.as_str() { "nodes" => 26, "nodes6" => 38, _ => 0 };
                if sz > 0 {
                    let c = n / sz; label!(cx, l, "{nm}: {c}"); let k = cx.add(&DH_NODES, b, v, s + n - v, Value::None); label!(cx, k, "Value: {c} nodes"); cx.open();
                    for i in 0..c { let q = s + i * sz; let t = addr(b, q + 20, sz - 20)?; let k = cx.add(&DH_NODE, b, q, sz, Value::None); label!(cx, k, "Node {} (id: {}, {}/Port: {t})", i + 1, b.d[q..q + 20].iter().map(|c| format!("{c:02x}")).collect::<String>(), if sz == 26 { "IPv4" } else { "IPv6" }); cx.open(); cx.bytes(&DH_ID, b, q, 20)?; dht_addr(cx, b, q + 20, sz - 20)?; cx.close(); }
                    cx.close(); if n % sz != 0 { cx.bytes(&DH_TRUNCATED_DATA, b, s + c * sz, n % sz)?; } m.1 += &format!(" Nodes={c}");
                } else if key == "ip" && matches!(n, 6 | 18) { label!(cx, l, "ip: {}", if n == 6 { std::net::Ipv4Addr::from(b.arr::<4>(s)?).to_string() } else { std::net::Ipv6Addr::from(b.arr::<16>(s)?).to_string() }); dht_addr(cx, b, s, n)?; }
                else {
                    let hex = HEXKEYS.contains(&key.as_str()); let t = if hex { raw.iter().map(|c| format!("{c:02x}")).collect() } else { btext(raw) }; cx.add_str(&DH_VAL, b, v, s + n - v, &t);
                    if d == 0 && key == "y" { let w = match raw { b"q" => "Request", b"r" => "Response", b"e" => "Error", _ => &t }; label!(cx, l, "{nm}: {w}"); if raw != b"q" { m.0 = w.into(); } } else { label!(cx, l, "{nm}: {t}"); }
                    if d == 0 && key == "q" { let mut c = t.chars(); m.0 = c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default(); } if d == 1 && matches!(key.as_str(), "target" | "info_hash") { let mut c = key.chars(); let k: String = c.next().map(|f| f.to_ascii_uppercase()).into_iter().chain(c).collect(); m.1 += &format!(" {k}={t}"); }
                }
                s + n
            }
        };
        cx.close(); cx.set_len(l, e - p); p = e;
    }
    cx.str(&DH_BENCODED_LIST_TERMINATOR, b, p, 1)?; Ok(p + 1)
}
fn dht_list<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, d: usize, m: &mut (String, String)) -> R<usize> {
    if d > 16 { return Err(Short); } let mut p = o + 1;
    while b.u8(p)? != b'e' { p = match b.u8(p)? { b'd' => { let k = cx.add(&DH_BENCODED_DICT, b, p, 0, Value::None); label!(cx, k, "Sub-dict: Dictionary..."); cx.open(); let e = dht_dict(cx, b, p, d + 1, m)?; cx.close(); cx.set_len(k, e - p); e } b'l' => { let k = cx.add(&DH_BENCODED_LIST, b, p, 0, Value::None); label!(cx, k, "Sub-list: list..."); cx.open(); let e = dht_list(cx, b, p, d + 1, m)?; cx.close(); cx.set_len(k, e - p); e } b'i' => { let e = b.find(p, b'e').ok_or(Short)?; let s = btext(b.bytes(p + 1, e - p - 1)?); cx.add_str(&DH_BENCODED_INT, b, p, e + 1 - p, &s); e + 1 } _ => { let (s, n) = bstr(b, p)?; let t = btext(b.bytes(s, n)?); cx.add_str(&DH_BENCODED_STRING, b, p, s + n - p, &t); s + n } }; }
    cx.str(&DH_BENCODED_LIST_TERMINATOR, b, p, 1)?; Ok(p + 1)
}
fn addr(b: Buf, o: usize, n: usize) -> R<String> { let p = b.be16(o + n - 2)?; Ok(if n == 6 { format!("{}:{p}", std::net::Ipv4Addr::from(b.arr::<4>(o)?)) } else { format!("[{}]:{p}", std::net::Ipv6Addr::from(b.arr::<16>(o)?)) }) }
fn dht_addr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, n: usize) -> R { if n == 6 { cx.ip4(&DH_IP, b, o)?; } else { cx.ip6(&DH_IP6, b, o)?; } cx.be(&DH_PORT, b, o + n - 2, 2)?; Ok(()) }

// ---- uTP ----
fn utp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&UT, b, b.len()); let t = b.u8(0)? >> 4; if b.u8(0)? & 15 != 1 || t > 4 { info!(cx, "uTP data"); cx.bytes(&UT_DATA, b, 0, b.len())?; return Ok(()); }
    cx.bits(&UT_VER, b, 0, 1, 0xf)?; cx.bits(&UT_TYPE, b, 0, 1, 0xf0)?; let mut x = cx.be(&UT_NEXT_EXTENSION_TYPE, b, 1, 1)?; let id = cx.be(&UT_CONNECTION_ID, b, 2, 2)?; cx.be(&UT_TIMESTAMP_US, b, 4, 4)?; cx.be(&UT_TIMESTAMP_DIFF_US, b, 8, 4)?; let w = cx.be(&UT_WND_SIZE, b, 12, 4)?; let s = cx.be(&UT_SEQ_NR, b, 16, 2)?; let a = cx.be(&UT_ACK_NR, b, 18, 2)?; let mut o = 20;
    info!(cx, "Connection ID:{id} [{}] Seq={s} Ack={a} Win={w}", UT_TYPE.lookup(t as u64).unwrap_or("Unknown"));
    while x != 0 { let n = b.u8(o + 1)? as usize; cx.add(&UT_EXTENSION, b, o, n + 2, Value::None); cx.open(); let y = cx.be(&UT_NEXT_EXTENSION_TYPE, b, o, 1)?; cx.be(&UT_EXTENSION_LEN, b, o + 1, 1)?; if x == 3 && n == 4 { cx.be(&UT_EXTENSION_CLOSE_REASON, b, o + 2, 4)?; } else { cx.bytes(if x < 3 { &UT_EXTENSION_BITMASK } else { &UT_EXTENSION_UNKNOWN }, b, o + 2, n)?; } cx.close(); o += n + 2; x = y; }
    let n = b.len().saturating_sub(o); cx.gen(&UT_LEN, Value::U(n as u64)); info_add!(cx, " Len={n}"); if n > 0 { let p = b.at(o); if t == 0 && p.d.starts_with(b"\x13BitTorrent protocol") { cx.call(bittorrent, p); } else { cx.bytes(&UT_DATA, p, 0, n)?; } } Ok(())
}

// ---- Bitcoin ----
fn bc_magic(d: &[u8]) -> bool { matches!(d.get(..4), Some([0xf9, 0xbe, 0xb4, 0xd9] | [0xfa, 0xbf, 0xb5, 0xda] | [0x0b, 0x11, 0x09, 0x07] | [0x1c, 0x16, 0x3f, 0x28] | [0x0a, 0x03, 0xcf, 0x40] | [0xfc, 0xc1, 0xb7, 0xdc] | [0xf9, 0xbe, 0xb4, 0xfe])) }
/// Compact-size integer: shown as `f` (one byte) or `g` (longer forms).
fn cs<'a>(cx: &mut Cx<'a>, f: &'static Field, g: &'static Field, b: Buf<'a>, o: usize) -> R<(u64, usize)> { let c = b.u8(o)?; let n = match c { 0xfd => { cx.le(f, b, o + 1, 2)?; return Ok((b.le(o + 1, 2)?, o + 3)); } 0xfe => { cx.le(f, b, o + 1, 4)?; return Ok((b.le(o + 1, 4)?, o + 5)); } 0xff => 8, _ => { cx.be(f, b, o, 1)?; return Ok((c as u64, o + 1)); } }; Ok((cx.le(g, b, o + 1, n)?, o + 1 + n)) }
fn csize(b: Buf, o: usize) -> R<(u64, usize)> { let c = b.u8(o)?; let n = match c { 0xfd => 2, 0xfe => 4, 0xff => 8, _ => return Ok((c as u64, o + 1)) }; Ok((b.le(o + 1, n)?, o + 1 + n)) }
fn bstring<'a>(cx: &mut Cx<'a>, h: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { let k = cx.add(h, b, o, 0, Value::None); cx.open(); let (n, p) = cs(cx, &BC_STRING_COUNT, &BC_STRING_COUNT64, b, o)?; cx.str(&BC_STRING_VALUE, b, p, n as usize)?; cx.close(); cx.set_len(k, p + n as usize - o); Ok(p + n as usize) }
fn bdata<'a>(cx: &mut Cx<'a>, h: &'static Field, b: Buf<'a>, o: usize) -> R<usize> { cx.add(h, b, o, 0, Value::None); cx.open(); let (n, p) = cs(cx, &BC_DATA_COUNT, &BC_DATA_COUNT64, b, o)?; cx.bytes(&BC_DATA_VALUE, b, p, n as usize)?; cx.close(); Ok(p + n as usize) }
fn services<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize) -> R {
    let v = cx.le(f, b, o, 8)?; const S: [(&Field, u64); 8] = [(&BC_SERVICES_NETWORK, 1), (&BC_SERVICES_GETUTXO, 2), (&BC_SERVICES_BLOOM, 4), (&BC_SERVICES_WITNESS, 8), (&BC_SERVICES_XTHIN, 0x10), (&BC_SERVICES_COMPACTFILTERS, 0x40), (&BC_SERVICES_NETWORKLIMITED, 0x400), (&BC_SERVICES_P2PV2, 0x800)];
    if cx.full() { let k = cx.nodes.len() - 1; for (f, m) in S { if v & m != 0 { append!(cx, k, ", {}", f.label); } } } cx.open(); cx.flags_le(b, o, 4, &S)?; cx.close(); Ok(())
}
fn baddr<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { services(cx, &BC_ADDRESS_SERVICES, b, o)?; cx.ip6(&BC_ADDRESS_ADDRESS, b, o + 8)?; cx.be(&BC_ADDRESS_PORT, b, o + 24, 2)?; Ok(()) }
fn bitcoin<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    info!(cx, ""); let mut o = 0;
    while o < b.len() { let n = (b.le32(o + 16)? as usize + 24).min(b.len() - o); let p = b.sub(o, n); cx.layer(&BC, p, n); if o > 0 { info_add!(cx, ", "); } o += n; cx.be(&BC_MAGIC, p, 0, 4)?; let c = p.bytes(4, 12)?; let c = c.iter().position(|c| *c == 0).map_or(c, |i| &c[..i]); cx.add(&BC_COMMAND, p, 4, 12, Value::S(std::str::from_utf8(c).unwrap_or("?"))); let c = p.d[4..16].split(|c| *c == 0).next().unwrap_or(b""); info_add!(cx, "{}", String::from_utf8_lossy(c)); cx.le(&BC_LENGTH, p, 16, 4)?; cx.be(&BC_CHECKSUM, p, 20, 4)?; bc_body(cx, p.at(24), c)?; }
    Ok(())
}
fn hashes<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, mut o: usize, n: u64) -> R<usize> { for _ in 0..n { cx.bytes(f, b, o, 32)?; o += 32; } Ok(o) }
fn secs<'a>(cx: &mut Cx<'a>, f: &'static Field, b: Buf<'a>, o: usize, n: usize) -> R { let t = b.le(o, n)?; unix_time(cx, f, b, o, t as i64, 0, n); Ok(()) }
fn bc_body<'a>(cx: &mut Cx<'a>, b: Buf<'a>, c: &[u8]) -> R {
    let all = b.len();
    match c {
        b"version" => {
            cx.add(&BC_VERSION, b, 0, all, Value::None); cx.open(); let v = cx.le(&BC_VERSION_VERSION, b, 0, 4)?; services(cx, &BC_VERSION_SERVICES, b, 4)?; secs(cx, &BC_VERSION_TIMESTAMP, b, 12, 8)?; cx.add(&BC_VERSION_ADDR_YOU, b, 20, 26, Value::None); cx.open(); baddr(cx, b, 20)?; cx.close();
            if v >= 106 { cx.add(&BC_VERSION_ADDR_ME, b, 46, 26, Value::None); cx.open(); baddr(cx, b, 46)?; cx.close(); cx.le(&BC_VERSION_NONCE, b, 72, 8)?; let mut o = bstring(cx, &BC_VERSION_USER_AGENT, b, 80)?; if v >= 209 { cx.le(&BC_VERSION_START_HEIGHT, b, o, 4)?; o += 4; } if v >= 70002 && o < all { cx.be(&BC_VERSION_RELAY, b, o, 1)?; } } cx.close();
        }
        b"addr" => { cx.add(&BC_ADDR, b, 0, all, Value::None); cx.open(); let (n, mut o) = cs(cx, &BC_ADDR_COUNT, &BC_ADDR_COUNT64, b, 0)?; for _ in 0..n { cx.bytes(&BC_ADDR_ADDRESS, b, o, 30)?; cx.open(); secs(cx, &BC_ADDR_TIMESTAMP, b, o, 4)?; baddr(cx, b, o + 4)?; cx.close(); o += 30; } cx.close(); }
        b"addrv2" => {
            cx.add(&BC_ADDRV2, b, 0, all, Value::None); cx.open(); let (n, mut o) = cs(cx, &BC_ADDRV2_COUNT, &BC_ADDRV2_COUNT64, b, 0)?;
            for _ in 0..n { let k = cx.add(&BC_ADDRV2_ITEM, b, o, 0, Value::None); let s = o; cx.open(); secs(cx, &BC_ADDRV2_TIMESTAMP, b, o, 4)?; o += 4; let (v, p) = csize(b, o)?; let w = p - o; let l = cx.add(&BC_ADDRV2_SERVICES, b, o, w, Value::U(v)); const S: [(&Field, u64); 8] = [(&BC_SERVICES_NETWORK, 1), (&BC_SERVICES_GETUTXO, 2), (&BC_SERVICES_BLOOM, 4), (&BC_SERVICES_WITNESS, 8), (&BC_SERVICES_XTHIN, 0x10), (&BC_SERVICES_COMPACTFILTERS, 0x40), (&BC_SERVICES_NETWORKLIMITED, 0x400), (&BC_SERVICES_P2PV2, 0x800)]; for (f, m) in S { if v & m != 0 { append!(cx, l, ", {}", f.label); } } cx.open(); for (f, m) in S { cx.add(f, b, o, w, Value::B(v & m != 0)); } cx.close(); o += w;
                let t = cx.be(&BC_ADDRV2_NETWORK, b, o, 1)?; let (z, p) = csize(b, o + 1)?; let z = z as usize; o = p; match (t, z) { (1, 4) => { cx.ip4(&BC_ADDRV2_ADDRESS_IPV4, b, o)?; } (2, 16) => { cx.ip6(&BC_ADDRV2_ADDRESS_IPV6, b, o)?; } _ => { cx.bytes(&BC_ADDRV2_ADDRESS_OTHER, b, o, z)?; } } o += z; cx.be(&BC_ADDRV2_PORT, b, o, 2)?; o += 2; cx.close(); cx.set_len(k, o - s); } cx.close();
        }
        b"inv" | b"getdata" | b"notfound" => { let (h, f, g, t, x) = match c[0] { b'i' => (&BC_INV, &BC_INV_COUNT, &BC_INV_COUNT64, &BC_INV_TYPE, &BC_INV_HASH), b'g' => (&BC_GETDATA, &BC_GETDATA_COUNT, &BC_GETDATA_COUNT64, &BC_GETDATA_TYPE, &BC_GETDATA_HASH), _ => (&BC_NOTFOUND, &BC_NOTFOUND_COUNT, &BC_NOTFOUND_COUNT64, &BC_NOTFOUND_TYPE, &BC_NOTFOUND_HASH) }; cx.add(h, b, 0, all, Value::None); cx.open(); let (n, mut o) = cs(cx, f, g, b, 0)?; for _ in 0..n { cx.le(t, b, o, 4)?; cx.bytes(x, b, o + 4, 32)?; o += 36; } cx.close(); }
        b"getblocks" => { cx.add(&BC_GETBLOCKS, b, 0, all, Value::None); cx.open(); cx.le(&BC_VERSION_VERSION, b, 0, 4)?; let (n, o) = cs(cx, &BC_GETBLOCKS_COUNT, &BC_GETBLOCKS_COUNT64, b, 4)?; let o = hashes(cx, &BC_GETBLOCKS_HASH_START, b, o, n)?; cx.bytes(&BC_GETBLOCKS_HASH_STOP, b, o, 32)?; cx.close(); }
        b"getheaders" => { cx.add(&BC_GETHEADERS, b, 0, all, Value::None); cx.open(); cx.le(&BC_HEADERS_VERSION, b, 0, 4)?; let (n, o) = cs(cx, &BC_GETHEADERS_COUNT, &BC_GETHEADERS_COUNT64, b, 4)?; let o = hashes(cx, &BC_GETHEADERS_HASH_START, b, o, n)?; cx.bytes(&BC_GETHEADERS_HASH_STOP, b, o, 32)?; cx.close(); }
        b"headers" => { cx.add(&BC_HEADERS, b, 0, all, Value::None); cx.open(); let (n, mut o) = cs(cx, &BC_HEADERS_COUNT, &BC_HEADERS_COUNT64, b, 0)?; for _ in 0..n { text!(cx, b, o, 81, "Header"); cx.open(); cx.le(&BC_HEADERS_VERSION, b, o, 4)?; cx.bytes(&BC_HEADERS_PREV_BLOCK, b, o + 4, 32)?; cx.bytes(&BC_HEADERS_MERKLE_ROOT, b, o + 36, 32)?; secs(cx, &BC_HEADERS_TIMESTAMP, b, o + 68, 4)?; cx.le(&BC_HEADERS_BITS, b, o + 72, 4)?; cx.le(&BC_HEADERS_NONCE, b, o + 76, 4)?; o = cs(cx, &BC_HEADERS_COUNT, &BC_HEADERS_COUNT64, b, o + 80)?.1; cx.close(); } cx.close(); }
        b"block" => { cx.add(&BC_BLOCK, b, 0, all, Value::None); cx.open(); cx.le(&BC_BLOCK_VERSION, b, 0, 4)?; cx.bytes(&BC_BLOCK_PREV_BLOCK, b, 4, 32)?; cx.bytes(&BC_BLOCK_MERKLE_ROOT, b, 36, 32)?; secs(cx, &BC_BLOCK_TIMESTAMP, b, 68, 4)?; cx.le(&BC_BLOCK_BITS, b, 72, 4)?; cx.le(&BC_BLOCK_NONCE, b, 76, 4)?; let (n, mut o) = cs(cx, &BC_BLOCK_NUM_TRANSACTIONS, &BC_BLOCK_NUM_TRANSACTIONS64, b, 80)?; for i in 0..n { if o >= all { break; } o = tx(cx, b, o, Some(i + 1))?; } cx.close(); }
        b"tx" => { tx(cx, b, 0, None)?; }
        b"ping" if all >= 8 => { cx.add(&BC_PING, b, 0, all, Value::None); cx.open(); cx.le(&BC_PING_NONCE, b, 0, 8)?; cx.close(); } b"pong" => { cx.add(&BC_PONG, b, 0, all, Value::None); cx.open(); cx.le(&BC_PONG_NONCE, b, 0, 8)?; cx.close(); }
        b"feefilter" => { cx.add(&BC_FEEFILTER, b, 0, all, Value::None); cx.open(); let v = cx.le(&BC_FEEFILTER_VALUE, b, 0, 8)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Minimal fee: {}.{:03} sat/B", v / 1000, v % 1000); } cx.close(); }
        b"sendcmpct" => { cx.add(&BC_SENDCMPCT, b, 0, all, Value::None); cx.open(); let a = b.u8(0)?; cx.add(&BC_SENDCMPCT_ANNOUNCE, b, 0, 1, Value::B(a != 0)); cx.le(&BC_SENDCMPCT_VERSION, b, 1, 8)?; cx.close(); }
        b"reject" => { cx.add(&BC_REJECT, b, 0, all, Value::None); cx.open(); let o = bstring(cx, &BC_REJECT_MESSAGE, b, 0)?; cx.be(&BC_REJECT_CCODE, b, o, 1)?; let o = bstring(cx, &BC_REJECT_REASON, b, o + 1)?; if o < all { cx.bytes(&BC_REJECT_DATA, b, o, all - o)?; } cx.close(); }
        b"filterload" => { cx.add(&BC_FILTERLOAD, b, 0, all, Value::None); cx.open(); let o = bdata(cx, &BC_FILTERLOAD_FILTER, b, 0)?; cx.le(&BC_FILTERLOAD_NHASHFUNC, b, o, 4)?; cx.le(&BC_FILTERLOAD_NTWEAK, b, o + 4, 4)?; cx.be(&BC_FILTERLOAD_NFLAGS, b, o + 8, 1)?; cx.close(); }
        b"filteradd" => { cx.add(&BC_FILTERADD, b, 0, all, Value::None); cx.open(); bdata(cx, &BC_FILTERADD_DATA, b, 0)?; cx.close(); }
        b"merkleblock" => { cx.add(&BC_MERKLEBLOCK, b, 0, all, Value::None); cx.open(); cx.le(&BC_MERKLEBLOCK_VERSION, b, 0, 4)?; cx.bytes(&BC_MERKLEBLOCK_PREV_BLOCK, b, 4, 32)?; cx.bytes(&BC_MERKLEBLOCK_MERKLE_ROOT, b, 36, 32)?; secs(cx, &BC_MERKLEBLOCK_TIMESTAMP, b, 68, 4)?; cx.le(&BC_MERKLEBLOCK_BITS, b, 72, 4)?; cx.le(&BC_MERKLEBLOCK_NONCE, b, 76, 4)?; cx.le(&BC_MERKLEBLOCK_NUM_TRANSACTIONS, b, 80, 4)?; let (n, o) = cs(cx, &BC_MERKLEBLOCK_HASHES_COUNT, &BC_MERKLEBLOCK_HASHES_COUNT64, b, 84)?; let o = hashes(cx, &BC_MERKLEBLOCK_HASHES_HASH, b, o, n)?; let (n, o) = cs(cx, &BC_MERKLEBLOCK_FLAGS_COUNT, &BC_MERKLEBLOCK_FLAGS_COUNT64, b, o)?; cx.bytes(&BC_MERKLEBLOCK_FLAGS_DATA, b, o, n as usize)?; cx.close(); }
        b"verack" | b"getaddr" | b"mempool" | b"sendheaders" | b"wtxidrelay" | b"sendaddrv2" | b"filterclear" | b"ping" | b"checkorder" | b"submitorder" | b"reply" | b"alert" => {}
        _ => { cx.add(&BC_COMMAND_UNKNOWN, b, 0, 0, Value::None); if all > 0 { cx.data(b); } }
    }
    Ok(())
}
fn tx<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, no: Option<u64>) -> R<usize> {
    let s = o; let k = cx.add(&BC_TX, b, o, 0, Value::None); if let Some(n) = no { label!(cx, k, "Tx message [ {n:4} ]"); } cx.open(); cx.le(&BC_TX_VERSION, b, o, 4)?; let mut o = o + 4; let wit = b.u8(o)? == 0 && b.u8(o + 1)? == 1; if wit { cx.bytes(&BC_TX_FLAG, b, o, 2)?; o += 2; }
    let (n, p) = cs(cx, &BC_TX_INPUT_COUNT, &BC_TX_INPUT_COUNT64, b, o)?; o = p;
    for _ in 0..n { let i = cx.add(&BC_TX_IN, b, o, 0, Value::None); let s = o; cx.open(); cx.add(&BC_TX_IN_PREV_OUTPUT, b, o, 36, Value::None); cx.open(); cx.bytes(&BC_TX_IN_PREV_OUTPUT_HASH, b, o, 32)?; cx.le(&BC_TX_IN_PREV_OUTPUT_INDEX, b, o + 32, 4)?; cx.close(); let (z, p) = cs(cx, &BC_TX_IN_SCRIPT_LENGTH, &BC_TX_IN_SCRIPT_LENGTH64, b, o + 36)?; cx.bytes(&BC_TX_IN_SIG_SCRIPT, b, p, z as usize)?; o = p + z as usize; cx.le(&BC_TX_IN_SEQ, b, o, 4)?; o += 4; cx.close(); cx.set_len(i, o - s); }
    let (m, p) = cs(cx, &BC_TX_OUTPUT_COUNT, &BC_TX_OUTPUT_COUNT64, b, o)?; o = p;
    for _ in 0..m { let i = cx.add(&BC_TX_OUT, b, o, 0, Value::None); let s = o; cx.open(); cx.le(&BC_TX_OUT_VALUE, b, o, 8)?; let (z, p) = cs(cx, &BC_TX_OUT_SCRIPT_LENGTH, &BC_TX_OUT_SCRIPT_LENGTH64, b, o + 8)?; cx.bytes(&BC_TX_OUT_SCRIPT, b, p, z as usize)?; o = p + z as usize; cx.close(); cx.set_len(i, o - s); }
    if wit { for _ in 0..n { let i = cx.add(&BC_TX_WITNESS, b, o, 0, Value::None); let s = o; cx.open(); let (c, p) = cs(cx, &BC_TX_WITNESS_COMPONENT_COUNT, &BC_TX_WITNESS_COMPONENT_COUNT64, b, o)?; o = p; for _ in 0..c { cx.add(&BC_TX_WITNESS_COMPONENT, b, o, 0, Value::None); cx.open(); let (z, p) = cs(cx, &BC_TX_WITNESS_COMPONENT_LENGTH, &BC_TX_WITNESS_COMPONENT_LENGTH64, b, o)?; cx.bytes(&BC_TX_WITNESS_COMPONENT_DATA, b, p, z as usize)?; o = p + z as usize; cx.close(); } cx.close(); cx.set_len(i, o - s); } }
    cx.le(&BC_TX_LOCK_TIME, b, o, 4)?; cx.close(); cx.set_len(k, o + 4 - s); Ok(o + 4)
}

// ---- SOCKS ----
// Kinds: 1 methods, 2 method chosen, 3/4 user name request/reply, 5 request, 6 reply, 7 v4 request, 8 v4 reply, 9 GSS-API, 10 relayed data.
#[derive(Default)]
struct Socks { client: u8, seen: bool, auth: u8, cmd: u8, port: u16, st: u8 }
/// Size of an address (type byte first) plus port.
fn so_addr(d: &[u8], o: usize) -> Option<usize> { Some(1 + 2 + match d.get(o)? { 1 => 4, 4 => 16, 3 => 1 + *d.get(o + 1)? as usize, _ => 0 }) }
impl Decoder for Socks {
    fn frame(&mut self, d: &[u8], cx: &mut FrameCx) -> Frame {
        if !self.seen { self.seen = true; self.client = cx.dir; self.st = if d[0] == 4 { 7 } else { 1 }; } let c = cx.dir == self.client;
        let need = |n: Option<usize>, short: usize| -> Result<usize, Frame> { match n { Some(n) if n <= d.len() => Ok(n), Some(n) => Err(Frame::Need(n)), None => Err(Frame::Need(short)) } };
        let (k, n) = match (self.st, c) {
            (1, true) => (1, need(d.get(1).map(|n| *n as usize + 2), 2)), (1 | 2, false) => (2, need(Some(2), 2)),
            (3, _) if self.auth == 2 => (if c { 3 } else { 4 }, if c { need(d.get(1).and_then(|u| d.get(2 + *u as usize).map(|p| 3 + *u as usize + *p as usize)), d.len() + 1) } else { need(Some(2), 2) }),
            (3, _) if self.auth == 1 => (9, need(if d.get(1) == Some(&255) { Some(2) } else { be16(d, 2).map(|n| n as usize + 4) }, 4)),
            (1..=5, true) => (5, need(so_addr(d, 3).map(|n| n + 3), d.len() + 1)), (6, false) => (6, need(so_addr(d, 3).map(|n| n + 3), d.len() + 1)),
            (7, true) => (7, need((|| { let e = 8 + memchr::memchr(0, d.get(8..)?)? + 1; if d[4..7] == [0; 3] && d[7] != 0 { Some(e + memchr::memchr(0, d.get(e..)?)? + 1) } else { Some(e) } })(), d.len() + 1)), (7 | 8, false) => (8, need(Some(8), 8)),
            _ => (10, Ok(d.len())),
        };
        let n = match n { Ok(n) => n, Err(Frame::Need(n)) if n > 600 => return Frame::Reject, Err(f) => return f };
        if matches!(k, 1 | 3 | 5) && d[0] != if k == 3 { 1 } else { 5 } { return Frame::Reject; }
        match k {
            1 => self.st = 2, 2 => { self.auth = d[1]; self.st = if matches!(d[1], 1 | 2) { 3 } else if d[1] == 255 { 10 } else { 5 }; } 4 => self.st = if d[1] == 0 { 5 } else { 10 }, 9 if !c => self.st = if d[1] == 1 { 5 } else { 10 },
            5 => { self.cmd = d[1]; self.port = be16(d, n - 2).unwrap_or(0); self.st = 6; } 7 => { self.cmd = d[1]; self.port = be16(d, 2).unwrap_or(0); self.st = 8; }
            6 | 8 => { let ok = d[1] == if k == 6 { 0 } else { 90 }; if self.cmd == 2 && ok { self.cmd = 0; } else { self.st = 10; if ok && self.cmd == 1 { cx.switch = REG.get(Tcp, self.port as u32).filter(|p| p.proto.name != "socks"); } } }
            _ => {}
        }
        for (f, v) in [(&SO_K, k as u64), (&SO_V, if matches!(k, 7 | 8) || self.st == 10 && self.auth == 0 && d[0] == 0 { 4 } else { 5 }), (&SO_C, self.cmd as u64), (&SO_P, self.port as u64)] { cx.meta.kv.push((f, Val::U(v))); }
        Frame::Pdu(n)
    }
}
fn so_show<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { let t = cx.be(&SO_ADDRESS_TYPE, b, o, 1)?; let o = match t { 1 => { cx.ip4(&SO_DST, b, o + 1)?; o + 5 } 4 => { cx.ip6(&SO_DSTV6, b, o + 1)?; o + 17 } 3 => { let n = b.u8(o + 1)? as usize; cx.str(&SO_REMOTE_NAME, b, o + 2, n)?; o + 2 + n } _ => o + 1 }; cx.be(&SO_PORT, b, o, 2)?; Ok(()) }
fn socks<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&SO, b, b.len()); let kv = Kv::of(cx); let k = kv.u(&SO_K).unwrap_or(if b.u8(0)? == 4 { 7 } else { 1 }); let v = kv.u(&SO_V).unwrap_or(5); info!(cx, "Version: {v} "); let cn = |c: u8| SO_COMMAND.lookup(c as u64).unwrap_or("Unknown");
    match k {
        1 => { cx.be(&SO_VERSION, b, 0, 1)?; let n = b.u8(1)? as usize; text!(cx, b, 1, n + 1, "Client Authentication Methods"); cx.open(); cx.be(&SO_AUTH_METHOD_COUNT, b, 1, 1)?; for i in 0..n { let m = cx.be(&SO_AUTH_METHOD, b, 2 + i, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Method[{i}]: {m} ({})", so_auth(m)); } } cx.close(); info_add!(cx, "Connect to server request"); }
        2 => { cx.be(&SO_VERSION, b, 0, 1)?; let m = cx.be(&SO_AUTH_ACCEPTED_METHOD, b, 1, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Accepted Auth Method: 0x{m:x} ({})", so_auth(m)); } info_add!(cx, "Connect to server response"); }
        3 => { cx.gen(&SO_VERSION, Value::U(5)); cx.be(&SO_SUBNEGOTIATION_VERSION, b, 0, 1)?; let n = b.u8(1)? as usize; cx.str(&SO_USERNAME, b, 2, n)?; let p = b.u8(2 + n)? as usize; cx.str(&SO_PASSWORD, b, 3 + n, p)?; info_add!(cx, "User authentication request"); }
        4 => { cx.gen(&SO_VERSION, Value::U(5)); cx.be(&SO_SUBNEGOTIATION_VERSION, b, 0, 1)?; let s = cx.be(&SO_AUTH_STATUS, b, 1, 1)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Status: {s} ({})", if s == 0 { "success" } else { "failure" }); } info_add!(cx, "User authentication reply"); }
        5 => { cx.be(&SO_VERSION, b, 0, 1)?; let c = b.u8(1)?; cx.be(&SO_COMMAND, b, 1, 1)?; cx.be(&SO_RESERVED, b, 2, 1)?; so_show(cx, b, 3)?; info_add!(cx, "Command Request - {}", cn(c)); }
        6 => { cx.be(&SO_VERSION, b, 0, 1)?; cx.be(&SO_RESULTS5, b, 1, 1)?; cx.be(&SO_RESERVED, b, 2, 1)?; so_show(cx, b, 3)?; info_add!(cx, "Command Response - {}", cn(kv.u(&SO_C).unwrap_or(0) as u8)); }
        7 => { cx.be(&SO_VERSION, b, 0, 1)?; let c = b.u8(1)?; cx.be(&SO_COMMAND, b, 1, 1)?; cx.be(&SO_PORT, b, 2, 2)?; cx.ip4(&SO_DST, b, 4)?; let (_, e) = cx.cstr(&SO_USERNAME, b, 8)?; if b.d[4..7] == [0; 3] && b.d[7] != 0 { cx.cstr(&SO_V4A_DNS_NAME, b, e)?; } info_add!(cx, "Command Request - {}", cn(c)); }
        8 => { cx.be(&SO_VERSION, b, 0, 1)?; cx.be(&SO_RESULTS, b, 1, 1)?; cx.be(&SO_PORT, b, 2, 2)?; cx.ip4(&SO_DST, b, 4)?; info_add!(cx, "Command Response - {}", cn(kv.u(&SO_C).unwrap_or(0) as u8)); }
        9 => { cx.gen(&SO_VERSION, Value::U(5)); cx.be(&SO_SUBNEGOTIATION_VERSION, b, 0, 1)?; cx.be(&SO_GSSAPI_COMMAND, b, 1, 1)?; if b.len() >= 4 { let n = cx.be(&SO_GSSAPI_LENGTH, b, 2, 2)? as usize; if n > 0 { cx.bytes(&SO_GSSAPI_DATA, b, 4, n)?; } } info_add!(cx, "GSSAPI authentication {}", if cx.dir == 0 { "request" } else { "reply" }); }
        _ => { cx.gen(&SO_VERSION, Value::U(v)); if let Some(p) = kv.u(&SO_P) { cx.gen(&SO_DSTPORT, Value::U(p)); if let Some(d) = REG.pick(Kind::Tcp, p as u16, p as u16, b.d).filter(|d| d.proto.name != "socks") { cx.call(d.run, b); return Ok(()); } } cx.data(b); }
    }
    Ok(())
}
fn so_auth(m: u64) -> &'static str { match m { 0 => "No authentication", 1 => "GSSAPI", 2 => "Username/Password", 3 => "Challenge-Handshake Authentication Protocol", 5 => "Challenge-Response Authentication Method", 6 => "Secure Sockets Layer", 7 => "NDS Authentication", 8 => "Multi-Authentication Framework", 0xff => "No acceptable methods", 0x80..=0xfe => "private method", _ => "unassigned" } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn peer_messages() { assert_eq!(bt_one(&[0, 0, 0, 5, 4, 0, 0, 0, 1]), Some(9)); assert_eq!(bt_one(&[0, 0, 0, 0]), Some(4)); assert_eq!(bt_one(&[0, 0]), None); assert_eq!(bt_one(&[9, 9, 9, 9, 99, 9, 9, 9, 9]), Some(9)); }
    #[test] fn bencoded_strings() { let b = Buf::new(b"4:spam"); assert!(matches!(bstr(b, 0), Ok((2, 4)))); assert!(bstr(Buf::new(b"9:spam"), 0).is_err()); }
}
