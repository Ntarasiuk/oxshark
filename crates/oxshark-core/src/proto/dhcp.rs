//! DHCP/BOOTP (RFC 951, 2131, 2132 and later option RFCs).
use super::{appkit::*, dns, ldap::guid};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

const TYPES: &[(u64, &str)] = &[(1, "Discover"), (2, "Offer"), (3, "Request"), (4, "Decline"), (5, "ACK"), (6, "NAK"), (7, "Release"), (8, "Inform"), (9, "Force Renew"), (10, "Lease query"), (11, "Lease Unassigned"), (12, "Lease Unknown"), (13, "Lease Active"), (14, "Bulk Lease Query"), (15, "Lease Query Done"), (16, "Active LeaseQuery"), (17, "Lease Query Status"), (18, "TLS")];
/// ARP hardware types.
pub fn hw(v: u64) -> Option<&'static str> { Some(match v { 0 => "NET/ROM pseudo", 1 => "Ethernet", 6 => "IEEE 802", 7 => "ARCNET", 15 => "Frame Relay DLCI", 18 => "Fibre Channel", 20 => "Serial Line", 24 => "IEEE 1394.1995", 27 => "EUI-64", 32 => "InfiniBand", _ => return None }) }
/// SMI private enterprise numbers common in DHCP, RADIUS and flow export.
pub fn enterprise(v: u64) -> Option<&'static str> {
    Some(match v { 0 => "Reserved", 2 => "IBM", 9 => "ciscoSystems", 11 => "Hewlett-Packard", 43 => "3Com", 63 => "Apple Computer, Inc.", 171 => "D-Link Systems, Inc.", 311 => "Microsoft", 343 => "Intel Corporation", 529 => "Ascend Communications Inc.", 2011 => "HUAWEI Technology Co.,Ltd", 2636 => "Juniper Networks, Inc.", 3561 => "The Broadband Forum (formerly 'ADSL Forum')", 4413 => "Broadcom Limited", 4491 => "Cable Television Laboratories, Inc.", 4526 => "Netgear", 8072 => "net-snmp", 9694 => "Arbor Networks", 10415 => "3GPP", 14823 => "Aruba, a Hewlett Packard Enterprise company", 14988 => "MikroTik", 25506 => "New H3C Technologies Co., Ltd", 29305 => "CERT Coordination Center", 35265 => "Eltex", 43793 => "systemd", _ => return None })
}
pub const ARCH: &[(u64, &str)] = &[(0, "IA x86 PC"), (1, "NEC/PC98"), (2, "IA64 PC"), (3, "DEC Alpha"), (4, "ArcX86"), (5, "Intel Lean Client"), (6, "EFI IA32"), (7, "EFI BC"), (8, "EFI Xscale"), (9, "EFI x86-64"), (10, "ARM 32-bit UEFI"), (11, "ARM 64-bit UEFI"), (12, "PowerPC Open Firmware"), (13, "PowerPC ePAPR"), (14, "PowerPC OPAL v3"), (15, "x86 uefi boot from http"), (16, "x64 uefi boot from http"), (17, "ebc boot from http"), (18, "arm uefi 32 boot from http"), (19, "arm uefi 64 boot from http"), (20, "pc/at bios boot from http"), (25, "RISC-V 32-bit UEFI"), (27, "RISC-V 64-bit UEFI")];
fields! {
    DHCP = proto("dhcp", "Dynamic Host Configuration Protocol", "DHCP");
    BOOTP = boolean("dhcp.bootp", "Frame is BOOTP").flag("True", "False");
    OP = uint("dhcp.type", "Message type").vals(&[(1, "Boot Request"), (2, "Boot Reply")]);
    HTYPE = hex("dhcp.hw.type", "Hardware type", 2).vals_fn(hw);
    HLEN = uint("dhcp.hw.len", "Hardware address length");
    HOPS = uint("dhcp.hops", "Hops");
    XID = hex("dhcp.id", "Transaction ID", 8);
    SECS = uint("dhcp.secs", "Seconds elapsed");
    FLAGS = hex("dhcp.flags", "Bootp flags", 4);
    F_BC = boolean("dhcp.flags.bc", "Broadcast flag").flag("Broadcast", "Unicast");
    F_RES = hex("dhcp.flags.reserved", "Reserved flags", 4);
    CI = ipv4("dhcp.ip.client", "Client IP address");
    YI = ipv4("dhcp.ip.your", "Your (client) IP address");
    SI = ipv4("dhcp.ip.server", "Next server IP address");
    GI = ipv4("dhcp.ip.relay", "Relay agent IP address");
    CMAC = mac("dhcp.hw.mac_addr", "Client MAC address");
    CPAD = bytes("dhcp.hw.addr_padding", "Client hardware address padding");
    CHW = bytes("dhcp.hw.addr", "Client hardware address");
    SNAME = string("dhcp.server", "Server host name");
    FILE = string("dhcp.file", "Boot file name");
    COOKIE = ipv4("dhcp.cookie", "Magic cookie");
    VSO = bytes("dhcp.vendor_specific_options", "Bootp vendor specific options");
    O_T = uint("dhcp.option.type", "Option");
    O_L = uint("dhcp.option.length", "Length");
    O_V = bytes("dhcp.option.value", "Value");
    O_END = uint("dhcp.option.end", "Option End");
    PADF = bytes("dhcp.option.padding", "Padding");
    MT = uint("dhcp.option.dhcp", "DHCP").vals(TYPES);
    PRL = uint("dhcp.option.request_list_item", "Parameter Request List Item").vals_fn(opt_name);
    OVER = uint("dhcp.option.option_overload", "Option Overload").vals(&[(1, "Boot file name holds options"), (2, "Server host name holds options"), (3, "Boot file and server host names hold options")]);
    O1 = ipv4("dhcp.option.subnet_mask", "Subnet Mask");
    O2 = int("dhcp.option.time_offset", "Time Offset");
    O3 = ipv4("dhcp.option.router", "Router");
    O4 = ipv4("dhcp.option.time_server", "Time Server");
    O5 = ipv4("dhcp.option.name_server", "Name Server");
    O6 = ipv4("dhcp.option.domain_name_server", "Domain Name Server");
    O7 = ipv4("dhcp.option.log_server", "Log Server");
    O8 = ipv4("dhcp.option.quotes_server", "Quotes Server");
    O9 = ipv4("dhcp.option.lpr_server", "LPR Server");
    O10 = ipv4("dhcp.option.impress_server", "Impress Server");
    O11 = ipv4("dhcp.option.resource_location_server", "Resource Location Server");
    O12 = string("dhcp.option.hostname", "Host Name");
    O13 = uint("dhcp.option.boot_file_size", "Boot File Size");
    O14 = string("dhcp.option.merit_dump_file", "Merit Dump File");
    O15 = string("dhcp.option.domain_name", "Domain Name");
    O16 = ipv4("dhcp.option.swap_server", "Swap Server");
    O17 = string("dhcp.option.root_path", "Root Path");
    O18 = string("dhcp.option.extension_path", "Extensions Path");
    O19 = boolean("dhcp.option.ip_forwarding", "IP Forwarding").flag("Enabled", "Disabled");
    O20 = boolean("dhcp.option.non_local_source_routing", "Non-Local Source Routing").flag("Enabled", "Disabled");
    O21A = ipv4("dhcp.option.policy_filter.ip", "IP Address");
    O21B = ipv4("dhcp.option.policy_filter.subnet_mask", "Subnet Mask");
    O22 = uint("dhcp.option.max_datagram_reassembly_size", "Maximum Datagram Reassembly Size");
    O23 = uint("dhcp.option.default_ip_ttl", "Default IP Time-to-Live");
    O24 = uint("dhcp.option.path_mtu_aging_timeout", "Path MTU Aging Timeout");
    O25 = uint("dhcp.option.path_mtu_plateau_table_item", "Path MTU Plateau Table Item");
    O26 = uint("dhcp.option.interface_mtu", "Interface MTU");
    O27 = boolean("dhcp.option.all_subnets_are_local", "All Subnets are Local").flag("Yes", "No");
    O28 = ipv4("dhcp.option.broadcast_address", "Broadcast Address");
    O29 = boolean("dhcp.option.perform_mask_discovery", "Perform Mask Discovery").flag("Enabled", "Disabled");
    O30 = boolean("dhcp.option.mask_supplier", "Mask Supplier").flag("Yes", "No");
    O31 = boolean("dhcp.option.perform_router_discover", "Perform Router Discover").flag("Enabled", "Disabled");
    O32 = ipv4("dhcp.option.router_solicitation_address", "Router Solicitation Address");
    O33A = ipv4("dhcp.option.static_route.ip", "Destination IP Address");
    O33B = ipv4("dhcp.option.static_route.router", "Destination Router");
    O34 = boolean("dhcp.option.trailer_encapsulation", "Trailer Encapsulation").flag("Enabled", "Disabled");
    O35 = uint("dhcp.option.arp_cache_timeout", "ARP Cache Timeout");
    O36 = boolean("dhcp.option.ethernet_encapsulation", "Ethernet Encapsulation").flag("Enabled", "Disabled");
    O37 = uint("dhcp.option.tcp_default_ttl", "TCP Default TTL");
    O38 = uint("dhcp.option.tcp_keepalive_interval", "TCP Keepalive Interval");
    O39 = boolean("dhcp.option.tcp_keepalive_garbage", "TCP Keepalive Garbage").flag("Enabled", "Disabled");
    O40 = string("dhcp.option.nis_domain", "Network Information Service Domain");
    O41 = ipv4("dhcp.option.nis_server", "Network Information Service Server");
    O42 = ipv4("dhcp.option.ntp_server", "Network Time Protocol Server");
    O44 = ipv4("dhcp.option.netbios_over_tcpip_name_server", "NetBIOS over TCP/IP Name Server");
    O45 = ipv4("dhcp.option.netbios_over_tcpip_dd_name_server", "NetBIOS over TCP/IP Datagram Distribution Name Server");
    O46 = uint("dhcp.option.netbios_over_tcpip_node_type", "NetBIOS over TCP/IP Node Type").vals(&[(1, "B-node"), (2, "P-node"), (4, "M-node"), (8, "H-node")]);
    O47 = string("dhcp.option.netbios_over_tcpip_scope", "NetBIOS over TCP/IP Scope");
    O48 = ipv4("dhcp.option.xwindows_system_font_server", "X Window System Font Server");
    O49 = ipv4("dhcp.option.xwindows_system_display_manager", "X Window System Display Manager");
    O50 = ipv4("dhcp.option.requested_ip_address", "Requested IP Address");
    O51 = uint("dhcp.option.ip_address_lease_time", "IP Address Lease Time");
    O54 = ipv4("dhcp.option.dhcp_server_id", "DHCP Server Identifier");
    O56 = string("dhcp.option.message", "Message");
    O57 = uint("dhcp.option.dhcp_max_message_size", "Maximum DHCP Message Size");
    O58 = uint("dhcp.option.renewal_time_value", "Renewal Time Value");
    O59 = uint("dhcp.option.rebinding_time_value", "Rebinding Time Value");
    O60 = string("dhcp.option.vendor_class_id", "Vendor class identifier");
    O62 = string("dhcp.option.novell_netware_ip_domain", "Novell/Netware IP domain");
    O64 = string("dhcp.option.nis_plus_domain", "Network Information Service+ Domain");
    O65 = ipv4("dhcp.option.nis_plus_server", "Network Information Service+ Server");
    O66 = string("dhcp.option.tftp_server_name", "TFTP Server Name");
    O67 = string("dhcp.option.bootfile_name", "Bootfile name");
    O68 = ipv4("dhcp.option.mobile_ip_home_agent", "Mobile IP Home Agent");
    O69 = ipv4("dhcp.option.smtp_server", "SMTP Server");
    O70 = ipv4("dhcp.option.pop3_server", "POP3 Server");
    O71 = ipv4("dhcp.option.nntp_server", "NNTP Server");
    O72 = ipv4("dhcp.option.default_www_server", "Default WWW Server");
    O73 = ipv4("dhcp.option.default_finger_server", "Default Finger Server");
    O74 = ipv4("dhcp.option.default_irc_server", "Default IRC Server");
    O75 = ipv4("dhcp.option.streettalk_server", "StreetTalk Server");
    O76 = ipv4("dhcp.option.streettalk_da_server", "StreetTalk Directory Assistance Server");
    UC = uint("dhcp.option.user_class", "Instance of User Class");
    UC_L = uint("dhcp.option.user_class.length", "User Class Length");
    UC_D = bytes("dhcp.option.user_class.data", "User Class Data");
    UC_T = string("dhcp.option.user_class.text", "User Class Data (Text)");
    FQ_F = hex("dhcp.fqdn.flags", "Flags", 2);
    FQ_N = boolean("dhcp.fqdn.n", "Server DDNS").flag("No server updates", "Some server updates");
    FQ_E = boolean("dhcp.fqdn.e", "Encoding").flag("Binary encoding", "ASCII encoding");
    FQ_O = boolean("dhcp.fqdn.o", "Server overrides").flag("Override", "No override");
    FQ_S = boolean("dhcp.fqdn.s", "Server").flag("Server", "Client");
    FQ_M = hex("dhcp.fqdn.mbz", "Reserved flags", 2);
    FQ_1 = uint("dhcp.fqdn.rcode1", "A-RR result");
    FQ_2 = uint("dhcp.fqdn.rcode2", "PTR-RR result");
    FQ_NM = string("dhcp.fqdn.name", "Client name");
    A_S = uint("dhcp.option.agent_information_option.suboption", "Option 82 Suboption").vals(&[(1, "Agent Circuit ID"), (2, "Agent Remote ID"), (3, "Reserved"), (4, "DOCSIS Device Class"), (5, "Link selection"), (6, "Subscriber ID"), (7, "RADIUS Attributes"), (8, "Authentication"), (9, "Vendor-Specific Information"), (10, "Flags"), (11, "Server ID Override"), (12, "Relay Agent Identifier"), (13, "Access Technology Type"), (14, "Access Network Name"), (15, "Access Point Name"), (16, "Access Point BSSID"), (17, "Operator Identifier"), (18, "Operator Realm"), (19, "DHCPv4 Relay Source Port"), (150, "Link selection (Cisco proprietary)"), (151, "VRF name/VPN ID"), (152, "Server ID Override (Cisco proprietary)")]);
    A_V = bytes("dhcp.option.agent_information_option.value", "Value");
    A_1 = bytes("dhcp.option.agent_information_option.agent_circuit_id", "Agent Circuit ID");
    A_2 = bytes("dhcp.option.agent_information_option.agent_remote_id", "Agent Remote ID");
    A_3 = bytes("dhcp.option.agent_information_option.reserved", "Reserved");
    A_4 = hex("dhcp.option.agent_information_option.docsis_device_class", "DOCSIS Device Class", 8);
    A_5 = ipv4("dhcp.option.agent_information_option.link_selection", "Link selection");
    A_6 = string("dhcp.option.agent_information_option.subscriber_id", "Subscriber ID");
    A_7 = bytes("dhcp.option.agent_information_option.radius_attributes", "RADIUS Attributes");
    A_8 = bytes("dhcp.option.agent_information_option.authentication", "Authentication");
    A_10 = hex("dhcp.option.agent_information_option.flags", "Flags", 2);
    A_11 = ipv4("dhcp.option.agent_information_option.server_id_override", "Server ID Override");
    A_12 = bytes("dhcp.option.agent_information_option.relay_agent_id", "Relay Agent Identifier");
    A_14 = string("dhcp.option.agent_information_option.ani_network_name", "Access Network Name");
    A_15 = string("dhcp.option.agent_information_option.ani_ap_name", "Access Point Name");
    A_16 = mac("dhcp.option.agent_information_option.ani_ap_bssid", "Access Point BSSID");
    A_17 = bytes("dhcp.option.agent_information_option.ani_operator_id", "Access Network Operator ID");
    A_18 = string("dhcp.option.agent_information_option.ani_operator_realm", "Access Network Operator Realm");
    A_150 = ipv4("dhcp.option.agent_information_option.link_selection_cisco", "Link selection (Cisco proprietary)");
    A_152 = ipv4("dhcp.option.agent_information_option.server_id_override_cisco", "Server ID Override (Cisco proprietary)");
    O_SL = uint("dhcp.option.suboption_length", "Length");
    ID_UUID = string("dhcp.client_id.uuid", "Client Identifier (UUID)");
    ID_T = uint("dhcp.client_id.type", "Type");
    ID_U = string("dhcp.client_id.undef", "Client Identifier");
    ID_IA = bytes("dhcp.client_id.iaid", "IAID");
    ID_DT = uint("dhcp.client_id.duid_type", "DUID Type").vals(super::dhcpv6::DUIDS);
    ID_LT = uint("dhcp.client_id.duid_llt_hw_type", "Hardware type").vals_fn(hw);
    ID_LL = uint("dhcp.client_id.duid_ll_hw_type", "Hardware type").vals_fn(hw);
    ID_TM = uint("dhcp.client_id.time", "Time");
    ID_LA = string("dhcp.client_id.link_layer_address", "Link layer address");
    ID_LE = mac("dhcp.client_id.link_layer_address_ether", "Link layer address (Ethernet)");
    ID_EN = uint("dhcp.client_id.enterprise_num", "Enterprise-number").vals_fn(enterprise);
    ID_ID = bytes("dhcp.client_id", "Identifier");
    O78V = uint("dhcp.option.slp_directory_agent.value", "Value").vals(&[(0, "Preferred DA"), (1, "Mandatory DA"), (128, "Backwards compatibility")]);
    O78A = ipv4("dhcp.option.slp_directory_agent.slpda_address", "IP Address");
    O79V = uint("dhcp.option.slp_service_scope.value", "Value").vals(&[(0, "Preferred Scope"), (1, "Mandatory Scope")]);
    O79S = string("dhcp.option.slp_service_scope.string", "SLP Service Scope");
    O85 = ipv4("dhcp.option.novell_dss.ip", "IP Address");
    O86 = string("dhcp.option.novell_ds_tree_name", "Novell Directory Services Tree Name");
    O87 = string("dhcp.option.novell_ds_context", "Novell Directory Services Context");
    O90P = uint("dhcp.option.dhcp_authentication.protocol", "Protocol").vals(&[(0, "configuration token"), (1, "delayed authentication"), (2, "delayed authentication (Obsolete)"), (3, "reconfigure key")]);
    O90A = uint("dhcp.option.dhcp_authentication.algorithm", "Algorithm");
    O90D = uint("dhcp.option.dhcp_authentication.alg_delay", "Delay Algorithm").vals(&[(1, "HMAC_MD5")]);
    O90R = uint("dhcp.option.dhcp_authentication.rdm", "Replay Detection Method").vals(&[(0, "Monotonically-increasing counter")]);
    O90V = hex("dhcp.option.dhcp_authentication.rdm_replay_detection", "RDM Replay Detection Value", 16);
    O90T = string("dhcp.option.dhcp_authentication.rdm_rdv", "Replay Detection Value");
    O90S = hex("dhcp.option.dhcp_authentication.secret_id", "Secret ID", 8);
    O90H = bytes("dhcp.option.dhcp_authentication.hmac_md5_hash", "HMAC MD5 Hash");
    O90I = string("dhcp.option.dhcp_authentication.information", "Authentication Information");
    O91 = uint("dhcp.option.client_last_transaction_time", "Client last transaction time");
    O92 = ipv4("dhcp.option.associated_ip_option", "Associated IP option");
    O93 = uint("dhcp.option.client_system_architecture", "Client System Architecture").vals(ARCH);
    O94A = uint("dhcp.client_network_id_major", "Major Version");
    O94B = uint("dhcp.client_network_id_minor", "Minor Version");
    O99W = uint("dhcp.option.civic_location.what", "What").vals(&[(0, "Location of the DHCP server"), (1, "Location of the network element believed to be closest to the client"), (2, "Location of the client")]);
    O99C = string("dhcp.option.civic_location.country", "Country");
    O99T = uint("dhcp.option.civic_location.ca_type", "CA Type");
    O99L = uint("dhcp.option.civic_location.ca_length", "CA Length");
    O99V = string("dhcp.option.civic_location.ca_value", "CA Value");
    O100 = string("dhcp.option.tz_pcode", "TZ PCode");
    O101 = string("dhcp.option.tz_tcode", "TZ TCode");
    O108 = uint("dhcp.option.ipv6only_preferred_wait_time", "IPv6-Only Preferred wait time");
    O112 = ipv4("dhcp.option.netinfo_parent_server_address", "NetInfo Parent Server Address");
    O113 = string("dhcp.option.netinfo_parent_server_tag", "NetInfo Parent Server Tag");
    O114 = string("dhcp.option.captive_portal", "Captive Portal");
    O116 = uint("dhcp.option.dhcp_auto_configuration", "DHCP Auto-Configuration").vals(&[(0, "DoNotAutoConfigure"), (1, "AutoConfigure")]);
    O117 = uint("dhcp.option.dhcp_name_service_search_option", "Name Service").vals(&[(0, "Local naming information (e.g., an /etc/hosts file on a UNIX machine)"), (6, "Domain Name Server Option"), (41, "Network Information Servers Option"), (44, "NetBIOS over TCP/IP Name Server Option"), (65, "Network Information Service+ Servers Option")]);
    O118 = ipv4("dhcp.option.subnet_selection_option", "Subnet Selection Option");
    O119 = string("dhcp.option.dhcp_dns_domain_search_list_fqdn", "FQDN");
    O120E = uint("dhcp.option.sip_server.encoding", "SIP Server Encoding").vals(&[(0, "Fully Qualified Domain Name"), (1, "IPv4 Address")]);
    O120N = string("dhcp.option.sip_server.name", "SIP Server Name");
    O120A = ipv4("dhcp.option.sip_server.address", "SIP Server Address");
    O121 = bytes("dhcp.option.classless_static_route", "Classless Static Route");
    O124E = uint("dhcp.option.vi_class.enterprise", "Enterprise").vals_fn(enterprise);
    O124L = uint("dhcp.option.vi_class.length", "Length"); O124I = uint("dhcp.option.vi_class.vendor_class_data.item.length", "Length");
    O124D = bytes("dhcp.option.vi_class.vendor_class_data.item.data", "Data");
    O125E = uint("dhcp.option.vi.enterprise", "Enterprise").vals_fn(enterprise);
    O136 = ipv4("dhcp.option.pana_agent", "PAA IPv4 Address");
    O137 = string("dhcp.option.lost_server_domain_name", "LoST Server Domain Name");
    O138 = ipv4("dhcp.option.capwap_access_controller", "CAPWAP Access Controllers");
    O142 = ipv4("dhcp.option.andsf_server", "ANDSF Server");
    O145 = uint("dhcp.option.forcerenew_nonce.algorithm", "Algorithm").vals(&[(1, "HMAC-MD5")]);
    O146R = hex("dhcp.option.rdnss.reserved", "Reserved", 2);
    O146P = uint("dhcp.option.rdnss.preference", "Preference").vals(&[(0, "Medium"), (1, "High"), (2, "Reserved"), (3, "Low")]);
    O146A = ipv4("dhcp.option.rdnss.primary_dns", "Primary DNS");
    O146B = ipv4("dhcp.option.rdnss.secondary_dns", "Secondary DNS");
    O146D = string("dhcp.option.rdnss.domain", "Domains and networks");
    PX_S = uint("dhcp.option.vendor.pxeclient.suboption", "Option 43 Suboption").vals(&[(1, "PXE mtftp IP"), (2, "PXE mtftp client port"), (3, "PXE mtftp server port"), (4, "PXE mtftp timeout"), (5, "PXE mtftp delay"), (6, "PXE discovery control"), (7, "PXE multicast address"), (8, "PXE boot servers"), (9, "PXE boot menu"), (10, "PXE menu prompt"), (11, "PXE multicast address alloc"), (12, "PXE credential types"), (71, "PXE boot item")]);
    PX_PAD = uint("dhcp.option.vendor.pxeclient.padding", "Padding");
    PX_END = uint("dhcp.option.vendor.pxeclient.end", "PXE Client End");
    PX_IP = ipv4("dhcp.option.vendor.pxeclient.mtftp_ip", "mtftp IP");
    PX_CP = uint("dhcp.option.vendor.pxeclient.mtftp_client_port", "mtftp client port");
    PX_SP = uint("dhcp.option.vendor.pxeclient.mtftp_server_port", "mtftp server port");
    PX_TO = uint("dhcp.option.vendor.pxeclient.mtftp_timeout", "mtftp timeout");
    PX_DL = uint("dhcp.option.vendor.pxeclient.mtftp_delay", "mtftp delay");
    PX_DC = hex("dhcp.option.vendor.pxeclient.discovery_control", "discovery control", 2);
    PX_D1 = boolean("dhcp.option.vendor.pxeclient.discovery_control.broadcast", "Disable Broadcast");
    PX_D2 = boolean("dhcp.option.vendor.pxeclient.discovery_control.multicast", "Disable Multicast");
    PX_D3 = boolean("dhcp.option.vendor.pxeclient.discovery_control.serverlist", "Serverlist only");
    PX_D4 = boolean("dhcp.option.vendor.pxeclient.discovery_control.bstrap", "Bootstrap override");
    PX_MC = ipv4("dhcp.option.vendor.pxeclient.multicast_address", "multicast address");
    PX_BS = bytes("dhcp.option.vendor.pxeclient.boot_servers", "boot servers");
    PX_BT = uint("dhcp.option.vendor.pxeclient.boot_servers.type", "Type");
    PX_BC = uint("dhcp.option.vendor.pxeclient.boot_servers.count", "IP count");
    PX_BI = ipv4("dhcp.option.vendor.pxeclient.boot_servers.ip", "IP");
    PX_BM = bytes("dhcp.option.vendor.pxeclient.boot_menu", "boot menu");
    PX_MT = uint("dhcp.option.vendor.pxeclient.boot_menu.type", "Type");
    PX_ML = uint("dhcp.option.vendor.pxeclient.boot_menu.length", "Length");
    PX_MD = string("dhcp.option.vendor.pxeclient.boot_menu.desc", "Description");
    PX_MP = bytes("dhcp.option.vendor.pxeclient.menu_prompt", "menu prompt");
    PX_MPT = uint("dhcp.option.vendor.pxeclient.menu_prompt.timeout", "Timeout");
    PX_MPP = string("dhcp.option.vendor.pxeclient.menu_prompt.prompt", "Prompt");
    PX_MA = bytes("dhcp.option.vendor.pxeclient.multicast_address_alloc", "multicast address alloc");
    PX_CR = bytes("dhcp.option.vendor.pxeclient.credential_types", "credential types");
    PX_I = bytes("dhcp.option.vendor.pxeclient.boot_item", "boot item");
    PX_IT = uint("dhcp.option.vendor.pxeclient.boot_item.type", "Type");
    PX_IL = bytes("dhcp.option.vendor.pxeclient.boot_item.layer", "Layer");
    O147 = string("dhcp.option.dots.ri", "DOTS Reference Identifier");
    O148 = ipv4("dhcp.option.dots.address", "DOTS Address");
    O150 = ipv4("dhcp.option.tftp_server_address", "TFTP Server Address");
    O151 = uint("dhcp.option.bulk_lease.status_code", "Status Code").vals(&[(0, "Success"), (1, "Unspecified failure"), (2, "Query terminated"), (3, "Malformed query"), (4, "Not allowed")]);
    O151M = string("dhcp.option.bulk_lease.status_code_message", "Status Code Message");
    O152 = time("dhcp.option.bulk_lease.base_time", "Base Time");
    O153 = uint("dhcp.option.bulk_lease.start_time_of_state", "Start Time Of State");
    O154 = time("dhcp.option.bulk_lease.query_start_time", "Query Start Time");
    O155 = time("dhcp.option.bulk_lease.query_end_time", "Query End Time");
    O156 = uint("dhcp.option.bulk_lease.dhcp_state", "Dhcp State").vals(&[(1, "Available"), (2, "Active"), (3, "Expired"), (4, "Released"), (5, "Abandoned"), (6, "Reset"), (7, "Remote"), (8, "Transitioning")]);
    O157 = boolean("dhcp.option.bulk_lease.data_source", "Data Source").flag("Remote", "Local");
    O158L = uint("dhcp.option.pcp.list_length", "List-Length");
    O158A = ipv4("dhcp.option.pcp.server", "PCP Server");
    O159O = uint("dhcp.option.portparams.offset", "Offset");
    O159L = uint("dhcp.option.portparams.psid_length", "PSID-Length");
    O159P = bytes("dhcp.option.portparams.psid", "PSID");
    O161 = string("dhcp.option.mudurl", "MUDURL");
    O209 = string("dhcp.option.pxe_config_file", "PXELINUX configuration file");
    O210 = string("dhcp.option.pxe_path_prefix", "PXELINUX path prefix");
    O211 = uint("dhcp.option.pxe_reboot_time", "PXELINUX Reboot Time");
    O212M = uint("dhcp.option.6RD.ipv4_mask_len", "6RD IPv4 Mask Length");
    O212L = uint("dhcp.option.6RD.prefix_len", "6RD Prefix Length");
    O212P = ipv6("dhcp.option.6RD.prefix", "6RD Prefix");
    O212R = ipv4("dhcp.option.6RD.border_relay_ip", "Border Relay IP");
    O252 = string("dhcp.option.private_proxy_autodiscovery", "Private/Proxy autodiscovery");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&DHCP, dhcp).on(&[On(Udp, 67), On(Udp, 68), On(Udp, 4011)])] };

/// Option contents.
enum K { Raw, Ips(&'static Field), IpPairs(&'static Field, &'static Field), S(&'static Field), U8(&'static Field), U8s(&'static Field), U16(&'static Field), U16s(&'static Field), Secs(&'static Field), Flag(&'static Field), Epoch(&'static Field), X(for<'a> fn(&mut Cx<'a>, Buf<'a>) -> R) }
use K::*;
static OPTS: &[(u8, &str, K)] = &[
    (0, "Padding", Raw), (1, "Subnet Mask", Ips(&O1)), (2, "Time Offset", X(time_offset)), (3, "Router", Ips(&O3)), (4, "Time Server", Ips(&O4)), (5, "Name Server", Ips(&O5)), (6, "Domain Name Server", Ips(&O6)), (7, "Log Server", Ips(&O7)), (8, "Quotes Server", Ips(&O8)), (9, "LPR Server", Ips(&O9)), (10, "Impress Server", Ips(&O10)),
    (11, "Resource Location Server", Ips(&O11)), (12, "Host Name", S(&O12)), (13, "Boot File Size", U16(&O13)), (14, "Merit Dump File", S(&O14)), (15, "Domain Name", S(&O15)), (16, "Swap Server", Ips(&O16)), (17, "Root Path", S(&O17)), (18, "Extensions Path", S(&O18)), (19, "IP Forwarding", Flag(&O19)), (20, "Non-Local Source Routing", Flag(&O20)),
    (21, "Policy Filter", IpPairs(&O21A, &O21B)), (22, "Maximum Datagram Reassembly Size", U16(&O22)), (23, "Default IP Time-to-Live", U8(&O23)), (24, "Path MTU Aging Timeout", Secs(&O24)), (25, "Path MTU Plateau Table", U16s(&O25)), (26, "Interface MTU", U16(&O26)), (27, "All Subnets are Local", Flag(&O27)), (28, "Broadcast Address", Ips(&O28)), (29, "Perform Mask Discovery", Flag(&O29)), (30, "Mask Supplier", Flag(&O30)),
    (31, "Perform Router Discover", Flag(&O31)), (32, "Router Solicitation Address", Ips(&O32)), (33, "Static Route", IpPairs(&O33A, &O33B)), (34, "Trailer Encapsulation", Flag(&O34)), (35, "ARP Cache Timeout", Secs(&O35)), (36, "Ethernet Encapsulation", Flag(&O36)), (37, "TCP Default TTL", U8(&O37)), (38, "TCP Keepalive Interval", Secs(&O38)), (39, "TCP Keepalive Garbage", Flag(&O39)), (40, "Network Information Service Domain", S(&O40)),
    (41, "Network Information Service Servers", Ips(&O41)), (42, "Network Time Protocol Servers", Ips(&O42)), (43, "Vendor-Specific Information", Raw), (44, "NetBIOS over TCP/IP Name Server", Ips(&O44)), (45, "NetBIOS over TCP/IP Datagram Distribution Name Server", Ips(&O45)), (46, "NetBIOS over TCP/IP Node Type", U8(&O46)), (47, "NetBIOS over TCP/IP Scope", S(&O47)), (48, "X Window System Font Server", Ips(&O48)), (49, "X Window System Display Manager", Ips(&O49)),
    (50, "Requested IP Address", Ips(&O50)), (51, "IP Address Lease Time", Secs(&O51)), (52, "Option Overload", U8(&OVER)), (53, "DHCP Message Type", U8(&MT)), (54, "DHCP Server Identifier", Ips(&O54)), (55, "Parameter Request List", U8s(&PRL)), (56, "Message", S(&O56)), (57, "Maximum DHCP Message Size", U16(&O57)), (58, "Renewal Time Value", Secs(&O58)), (59, "Rebinding Time Value", Secs(&O59)), (60, "Vendor class identifier", S(&O60)),
    (61, "Client identifier", X(client_id)), (62, "Novell/Netware IP domain", S(&O62)), (63, "Novell Options", Raw), (64, "Network Information Service+ Domain", S(&O64)), (65, "Network Information Service+ Servers", Ips(&O65)), (66, "TFTP Server Name", S(&O66)), (67, "Bootfile name", S(&O67)), (68, "Mobile IP Home Agent", Ips(&O68)), (69, "SMTP Server", Ips(&O69)), (70, "POP3 Server", Ips(&O70)), (71, "NNTP Server", Ips(&O71)),
    (72, "Default WWW Server", Ips(&O72)), (73, "Default Finger Server", Ips(&O73)), (74, "Default IRC Server", Ips(&O74)), (75, "StreetTalk Server", Ips(&O75)), (76, "StreetTalk Directory Assistance Server", Ips(&O76)), (77, "User Class Information", X(user_class)), (78, "Directory Agent Information", X(slp_da)), (79, "Service Location Agent Scope", X(slp_scope)), (80, "Rapid commit", Raw), (81, "Client Fully Qualified Domain Name", X(fqdn)),
    (82, "Agent Information Option", X(agent)), (83, "iSNS", Raw), (85, "Novell Directory Services Servers", Ips(&O85)), (86, "Novell Directory Services Tree Name", S(&O86)), (87, "Novell Directory Services Context", S(&O87)), (88, "BCMCS Controller Domain Name", Raw), (89, "BCMCS Controller IPv4 address", Raw), (90, "Authentication", X(auth)), (91, "Client last transaction time", Secs(&O91)), (92, "Associated IP option", Ips(&O92)),
    (93, "Client System Architecture", U16s(&O93)), (94, "Client Network Device Interface", X(ndi)), (95, "LDAP", Raw), (97, "UUID/GUID-based Client Identifier", X(client_id)), (98, "Open Group's User Authentication", Raw), (99, "Civic Addresses Configuration", X(civic)), (100, "PCode", S(&O100)), (101, "TCode", S(&O101)), (108, "IPv6-Only Preferred", Secs(&O108)), (112, "NetInfo Parent Server Address", Ips(&O112)), (113, "NetInfo Parent Server Tag", S(&O113)),
    (114, "DHCP Captive-Portal", S(&O114)), (116, "DHCP Auto-Configuration", U8(&O116)), (117, "Name Service Search", U16s(&O117)), (118, "Subnet Selection Option", Ips(&O118)), (119, "Domain Search", X(search)), (120, "SIP Servers", X(sip)), (121, "Classless Static Route", X(routes)), (122, "CableLabs Client Configuration", Raw), (123, "Coordinate-based Location Configuration", Raw), (124, "V-I Vendor Class", X(vi_class)), (125, "V-I Vendor-specific Information", X(vi_info)),
    (136, "PANA Authentication Agent", Ips(&O136)), (137, "LoST Server Domain Name", S(&O137)), (138, "CAPWAP Access Controllers", Ips(&O138)), (139, "IPv4 Address-MoS", Raw), (140, "IPv4 FQDN-MoS", Raw), (141, "SIP UA Configuration Domains", Raw), (142, "IPv4 Address ANDSF", Ips(&O142)), (144, "Geospatial Location", Raw), (145, "Forcerenew Nonce Capable", U8s(&O145)), (146, "RDNSS Selection", X(rdnss)), (147, "DOTS Reference Identifier", S(&O147)), (148, "DOTS Address", Ips(&O148)),
    (150, "TFTP Server Address", Ips(&O150)), (151, "Leasequery Status code", X(lq_status)), (152, "Leasequery Base Time", Epoch(&O152)), (153, "Leasequery Start Time of State", Secs(&O153)), (154, "Leasequery Query Start Time", Epoch(&O154)), (155, "Leasequery Query End Time", Epoch(&O155)), (156, "Leasequery Dhcp State", U8(&O156)), (157, "Leasequery Data Source", Flag(&O157)), (158, "PCP Server", X(pcp)), (159, "Portparams", X(portparams)),
    (160, "Unassigned (ex DHCP Captive-Portal)", S(&O114)), (161, "Manufacturer Usage Description", S(&O161)), (175, "Etherboot", Raw), (176, "IP Telephone", Raw), (177, "Etherboot", Raw), (208, "PXELINUX Magic", Raw), (209, "PXE Configuration file", S(&O209)), (210, "PXE Path Prefix", S(&O210)), (211, "Reboot Time", Secs(&O211)), (212, "6RD", X(sixrd)), (213, "V4 Access Domain", Raw), (220, "Subnet Allocation", Raw), (221, "Virtual Subnet Selection", Raw),
    (242, "Private/Avaya IP Telephone", Raw), (249, "Private/Classless Static Route (Microsoft)", X(routes)), (252, "Private/Proxy autodiscovery", S(&O252)), (255, "End", Raw),
];
fn opt_name(v: u64) -> Option<&'static str> { OPTS.binary_search_by_key(&v, |o| o.0 as u64).ok().map(|i| OPTS[i].1).or(match v { 224..=254 => Some("Private"), 0..=254 => Some("Unassigned"), _ => None }) }

fn dhcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let n = cx.layer(&DHCP, b, b.len());
    let op = b.u8(0)?;
    let magic = b.d.get(236..240) == Some(&[99, 130, 83, 99]);
    let x = b.be32(4)?;
    // Message type and overloads are needed before the fixed part is shown.
    let mut long: Vec<(u8, u8, u8, Vec<u8>)> = vec![];
    if magic {
        each(&b.d[240..], &mut long);
        let over = long.iter().find(|x| x.0 == 52).and_then(|x| x.3.first().copied()).unwrap_or(0);
        if over & 1 != 0 { each(&b.d[108..236], &mut long); }
        if over & 2 != 0 { each(&b.d[44..108], &mut long); }
    }
    let first = |c: u8| long.iter().find(|x| x.0 == c).and_then(|x| x.3.first().copied());
    let mt = first(53); let over = first(52).unwrap_or(0);
    // PXE vendor options are recognised by the vendor class.
    let pxe = long.iter().any(|x| x.0 == 60 && x.3.starts_with(b"PXEClient"));
    let proxy = cx.sport == Some(4011) || cx.dport == Some(4011);
    let ty = mt.map(|t| MT.lookup(t as u64).map_or_else(|| format!("Unknown Message Type (0x{t:02x})"), String::from));
    match &ty {
        Some(t) => { info!(cx, "{}DHCP {t:<8} - Transaction ID 0x{x:x}", if proxy { "proxy" } else { "" }); append!(cx, n, " ({t})"); }
        None => {
            cx.protocol = "BOOTP";
            cx.gen(&BOOTP, Value::B(true));
            match op { 1 => { let m: [u8; 6] = b.arr(28)?; info!(cx, "Boot Request from {}", mac_str(&m)); } 2 => info!(cx, "Boot Reply"), _ => info!(cx, "Unknown") }
        }
    }
    cx.be(&OP, b, 0, 1)?; cx.be(&HTYPE, b, 1, 1)?; let hl = cx.be(&HLEN, b, 2, 1)? as usize; cx.be(&HOPS, b, 3, 1)?; cx.be(&XID, b, 4, 4)?; cx.be(&SECS, b, 8, 2)?;
    let f = b.be16(10)?;
    let k = cx.add(&FLAGS, b, 10, 2, Value::U(f as u64)); label!(cx, k, "Bootp flags: 0x{f:04x}{}", if f & 0x8000 != 0 { ", Broadcast flag (Broadcast)" } else { " (Unicast)" });
    cx.open(); cx.flags(b, 10, 2, &[(&F_BC, 0x8000), (&F_RES, 0x7fff)])?; cx.close();
    for (o, f) in [(12, &CI), (16, &YI), (20, &SI), (24, &GI)] { cx.ip4(f, b, o)?; }
    if hl == 6 && matches!(b.u8(1)?, 1 | 6) { cx.mac(&CMAC, b, 28)?; cx.bytes(&CPAD, b, 34, 10)?; }
    else if hl > 0 { let hl = hl.min(16); cx.bytes(&CHW, b, 28, hl)?; if hl < 16 { cx.bytes(&CPAD, b, 28 + hl, 16 - hl)?; } }
    else { text!(cx, b, 28, 16, "Client address not given"); }
    for (o, l, bit, f, nm) in [(44, 64, 2, &SNAME, "Server"), (108, 128, 1, &FILE, "Boot file")] {
        if over & bit != 0 { text!(cx, b, o, l, "{nm} name option overloaded by DHCP"); cx.open(); options(cx, b.sub(o, l), 0, &mut long, pxe)?; cx.close(); }
        else if b.u8(o)? != 0 { let s = b.bytes(o, l)?; let e = s.iter().position(|c| *c == 0).unwrap_or(l); let s = cx.utf8(&s[..e]); cx.add(f, b, o, l, Value::S(s)); }
        else { let k = cx.add(f, b, o, l, Value::S("")); label!(cx, k, "{} name not given", if bit == 2 { "Server host" } else { "Boot file" }); }
    }
    if magic { cx.ip4(&COOKIE, b, 236)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Magic cookie: DHCP"); } options(cx, b, 240, &mut long, pxe)?; }
    else if b.len() > 236 { let l = (b.len() - 236).min(64); cx.bytes(&VSO, b, 236, l)?; }
    Ok(())
}
/// Collects (code, count, shown, joined data) for every option, as RFC 3396 allows splitting.
fn each(d: &[u8], out: &mut Vec<(u8, u8, u8, Vec<u8>)>) {
    let mut o = 0;
    while o + 1 < d.len() {
        let (t, l) = (d[o], d[o + 1] as usize);
        if t == 0 { o += 1; continue; }
        if t == 255 { return; }
        let Some(v) = d.get(o + 2..o + 2 + l) else { return };
        match out.iter_mut().find(|x| x.0 == t) { Some(x) => { x.1 = x.1.saturating_add(1); x.3.extend_from_slice(v); } None => out.push((t, 1, 0, v.to_vec())) }
        o += 2 + l;
    }
}
fn options<'a>(cx: &mut Cx<'a>, b: Buf<'a>, mut o: usize, long: &mut [(u8, u8, u8, Vec<u8>)], pxe: bool) -> R {
    while o < b.len() {
        let c = b.d[o];
        if c == 0 {
            let l = b.d[o..].iter().take_while(|x| **x == 0).count();
            if o + l == b.len() { cx.bytes(&PADF, b, o, l)?; return Ok(()); }
            let k = cx.add(&O_T, b, o, l, Value::U(0)); label!(cx, k, "Option: (0) Padding"); cx.open(); cx.bytes(&PADF, b, o, l)?; cx.close();
            o += l; continue;
        }
        if c == 255 {
            let k = cx.add(&O_T, b, o, 1, Value::U(0)); label!(cx, k, "Option: (255) End");
            cx.open(); cx.be(&O_END, b, o, 1)?; cx.close();
            o += 1; if o < b.len() && b.len() != 64 && b.len() != 128 { cx.bytes(&PADF, b, o, b.len() - o)?; }
            return Ok(());
        }
        let l = b.u8(o + 1)? as usize;
        let nm = opt_name(c as u64).unwrap_or("Unknown");
        let k = cx.add(&O_T, b, o, 2 + l, Value::U(c as u64)); label!(cx, k, "Option: ({c}) {nm}");
        cx.open();
        cx.be(&O_L, b, o + 1, 1)?;
        let v = b.bytes(o + 2, l)?; cx.add(&O_V, b, o + 2, l, Value::Y(v));
        let mut s = b.sub(o + 2, l);
        let mut last = true;
        if let Some(x) = long.iter_mut().find(|x| x.0 == c && x.1 > 1) {
            x.2 = x.2.saturating_add(1); last = x.2 >= x.1;
            text!(cx, b, o, 2 + l, "Encoding Long Options detected (RFC 3396): {}/{}", x.2, x.1);
            if last { s = cx.source_vec("Long option", &x.3); }
        }
        if c == 43 && pxe && last { append!(cx, k, " (PXEClient)"); let d = cx.depth; if vendor_pxe(cx, s).is_err() { cx.depth = d; cx.expert(Sev::Error, "Protocol", "Option length is not valid"); } }
        else if last && !s.is_empty() { let d = cx.depth; if let Ok(i) = OPTS.binary_search_by_key(&c, |x| x.0) { if value(cx, s, &OPTS[i].2, k, c).is_err() { cx.depth = d; cx.expert(Sev::Error, "Protocol", "Option length is not valid"); } } }
        cx.close();
        o += 2 + l;
    }
    Ok(())
}
fn value<'a>(cx: &mut Cx<'a>, b: Buf<'a>, k: &K, n: N, code: u8) -> R {
    match k {
        Raw => {}
        Ips(f) => { for o in (0..b.len()).step_by(4) { let a = cx.ip4(f, b, o)?; if matches!(code, 1 | 16 | 28 | 32 | 50 | 54) && o == 0 { append!(cx, n, " ({})", std::net::Ipv4Addr::from(a)); } } }
        IpPairs(f, g) => for o in (0..b.len()).step_by(8) { cx.ip4(f, b, o)?; cx.ip4(g, b, o + 4)?; },
        S(f) => { let e = b.find(0, 0).unwrap_or(b.len()); let s = cx.utf8(&b.d[..e]); cx.add(f, b, 0, b.len(), Value::S(s)); }
        U8(f) => { let v = cx.be(f, b, 0, 1)?; if code == 53 { append!(cx, n, " ({})", f.lookup(v).unwrap_or("Unknown")); } }
        U8s(f) => for o in 0..b.len() { let v = cx.be(f, b, o, 1)?; if code == 55 && cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Parameter Request List Item: ({v}) {}", opt_name(v).unwrap_or("Unknown")); } },
        U16(f) => { cx.be(f, b, 0, 2)?; }
        U16s(f) => for o in (0..b.len()).step_by(2) { cx.be(f, b, o, 2)?; },
        Secs(f) => { let v = cx.be(f, b, 0, 4)?; if cx.full() { let k = cx.nodes.len() - 1; if v == 0xffff_ffff { label!(cx, k, "{}: infinity ({v})", f.label); } else { label!(cx, k, "{}: {} ({v})", f.label, span(v)); } } }
        Flag(f) => { let v = b.u8(0)?; cx.add(f, b, 0, 1, Value::B(v != 0)); }
        Epoch(f) => { let v = b.be32(0)?; cx.add(f, b, 0, 4, Value::T((v as i64 - 2_208_988_800) * 1_000_000_000)); }
        X(f) => f(cx, b)?,
    }
    Ok(())
}
fn time_offset<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let v = cx.be_i(&O2, b, 0, 4)?; if cx.full() { let k = cx.nodes.len() - 1; label!(cx, k, "Time Offset: {}{} ({v})", if v < 0 { "-" } else { "" }, span(v.unsigned_abs())); } Ok(()) }
fn client_id<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, l) = (b.u8(0)?, b.len());
    if t == 255 && l >= 8 {
        cx.bytes(&ID_IA, b, 1, 4)?;
        let d = cx.be(&ID_DT, b, 5, 2)?;
        match d {
            1 | 3 => {
                cx.be(if d == 1 { &ID_LT } else { &ID_LL }, b, 7, 2)?; let mut o = 9;
                if d == 1 { cx.be(&ID_TM, b, 9, 4)?; o = 13; }
                if o >= l { cx.add(&ID_LA, b, 0, l, Value::S("<No address>")); } else { let s = if matches!(b.be16(7)?, 1 | 6) && l - o == 6 { mac_str(&b.d[o..]) } else { hexstr(&b.d[o..]).to_string() }; cx.add_str(&ID_LA, b, o, l - o, &s); if b.be16(7)? == 1 && l - o == 6 { cx.mac(&ID_LE, b, o)?; } }
            }
            2 => { cx.be(&ID_EN, b, 7, 4)?; if l > 11 { cx.bytes(&ID_ID, b, 11, l - 11)?; } }
            _ => {}
        }
    } else if l < 4 {
    } else if l == 7 && t == 1 { cx.be(&HTYPE, b, 0, 1)?; cx.mac(&CMAC, b, 1)?; }
    else if l == 17 && t == 0 { let s = guid(&b.d[1..]); cx.add_str(&ID_UUID, b, 1, 16, &s); }
    else if t == 0 && l > 1 { cx.be(&ID_T, b, 0, 1)?; cx.str(&ID_U, b, 1, l - 1)?; }
    else if l > 1 && t < 48 { cx.be(&HTYPE, b, 0, 1)?; cx.bytes(&CHW, b, 1, l - 1)?; }
    Ok(())
}
fn user_class<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    // RFC 3004 wants length-prefixed items, but bare text (iPXE) is common.
    let mut o = 0; while o < b.len() { let l = b.d[o] as usize; if l == 0 { break; } o += 1 + l; }
    if o != b.len() { if is_text(b.d) { cx.str(&UC_T, b, 0, b.len())?; } return Ok(()); }
    let (mut o, mut i) = (0, 0);
    while o < b.len() { let l = b.u8(o)? as usize; let k = cx.add(&UC, b, o, 1 + l, Value::U(i)); label!(cx, k, "Instance of User Class: [{i}]"); cx.open(); cx.be(&UC_L, b, o, 1)?; cx.bytes(&UC_D, b, o + 1, l)?; cx.close(); o += 1 + l; i += 1; }
    Ok(())
}
fn slp_da<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let v = cx.be(&O78V, b, 0, 1)?; for o in (if v == 0x80 { 2 } else { 1 }..b.len()).step_by(4) { cx.ip4(&O78A, b, o)?; } Ok(()) }
fn slp_scope<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.be(&O79V, b, 0, 1)?; cx.str(&O79S, b, 1, b.len() - 1)?; Ok(()) }
fn fqdn<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let f = cx.be(&FQ_F, b, 0, 1)?; cx.open(); cx.flags(b, 0, 1, &[(&FQ_M, 0xf0), (&FQ_N, 8), (&FQ_E, 4), (&FQ_O, 2), (&FQ_S, 1)])?; cx.close();
    cx.be(&FQ_1, b, 1, 1)?; cx.be(&FQ_2, b, 2, 1)?;
    if b.len() > 3 { if f & 4 != 0 { let s = labels(b.d, 3)?.0; cx.add_str(&FQ_NM, b, 3, b.len() - 3, &s); } else { cx.str(&FQ_NM, b, 3, b.len() - 3)?; } }
    Ok(())
}
/// DNS wire-format name at `o`; a missing root label is accepted. Returns the text and next offset.
pub fn labels(d: &[u8], o: usize) -> R<(String, usize)> {
    let mut s = String::new(); let mut p = o;
    while p < d.len() {
        let l = d[p] as usize; p += 1;
        if l == 0 { break; }
        if l & 0xc0 != 0 { return Err(Short); }
        if !s.is_empty() { s.push('.'); }
        s.push_str(&String::from_utf8_lossy(d.get(p..p + l).ok_or(Short)?)); p += l;
    }
    Ok((s, p))
}
fn agent<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let (t, l) = (b.u8(o)?, b.u8(o + 1)? as usize);
        let k = cx.add(&A_S, b, o, 2 + l, Value::U(t as u64)); label!(cx, k, "Option 82 Suboption: ({t}) {}", A_S.lookup(t as u64).unwrap_or("Unknown"));
        cx.open();
        cx.be(&O_SL, b, o + 1, 1)?; let v = b.bytes(o + 2, l)?; cx.add(&A_V, b, o + 2, l, Value::Y(v));
        let p = o + 2;
        match t {
            1 | 2 | 3 | 7 | 8 | 12 | 17 => { cx.bytes(match t { 1 => &A_1, 2 => &A_2, 3 => &A_3, 7 => &A_7, 8 => &A_8, 12 => &A_12, _ => &A_17 }, b, p, l)?; }
            4 if l == 4 => { cx.be(&A_4, b, p, 4)?; }
            5 | 11 | 150 | 152 if l == 4 => { cx.ip4(match t { 5 => &A_5, 11 => &A_11, 150 => &A_150, _ => &A_152 }, b, p)?; }
            6 | 14 | 15 | 18 => { cx.str(match t { 6 => &A_6, 14 => &A_14, 15 => &A_15, _ => &A_18 }, b, p, l)?; }
            10 if l == 1 => { cx.be(&A_10, b, p, 1)?; }
            16 if l == 6 => { cx.mac(&A_16, b, p)?; }
            _ => {}
        }
        cx.close();
        o += 2 + l;
    }
    Ok(())
}
fn auth<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let p = cx.be(&O90P, b, 0, 1)?;
    cx.be(if p == 1 { &O90D } else { &O90A }, b, 1, 1)?; let r = cx.be(&O90R, b, 2, 1)?; if r == 0 { cx.be(&O90V, b, 3, 8)?; } else { cx.str(&O90T, b, 3, 8)?; }
    let l = b.len();
    if p == 1 && b.u8(1)? == 1 && l >= 31 { cx.be(&O90S, b, 11, 4)?; cx.bytes(&O90H, b, 15, 16)?; } else if l > 11 { cx.str(&O90I, b, 11, l - 11)?; }
    Ok(())
}
fn ndi<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { if b.u8(0)? == 1 { cx.be(&O94A, b, 1, 1)?; cx.be(&O94B, b, 2, 1)?; } Ok(()) }
fn civic<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.be(&O99W, b, 0, 1)?; cx.str(&O99C, b, 1, 2)?;
    let mut o = 3;
    while o < b.len() { cx.be(&O99T, b, o, 1)?; let l = cx.be(&O99L, b, o + 1, 1)? as usize; if l > 0 { cx.str(&O99V, b, o + 2, l)?; } o += 2 + l; }
    Ok(())
}
fn search<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let mut o = 0; while o < b.len() { let (s, l, _) = dns::name(cx, b, o)?; cx.add(&O119, b, o, l, Value::S(s)); if l == 0 { return Err(Short); } o += l; } Ok(()) }
fn sip<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let e = cx.be(&O120E, b, 0, 1)?;
    let mut o = 1;
    while o < b.len() { if e == 1 { cx.ip4(&O120A, b, o)?; o += 4; } else { let (s, l, _) = dns::name(cx, b, o)?; cx.add(&O120N, b, o, l, Value::S(s)); if l == 0 { return Err(Short); } o += l; } }
    Ok(())
}
fn routes<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let w = b.u8(o)? as usize; if w > 32 { return Err(Short); }
        let n = w.div_ceil(8);
        let mut a = [0u8; 4]; a[..n].copy_from_slice(b.bytes(o + 1, n)?);
        let r = std::net::Ipv4Addr::from(b.arr::<4>(o + 1 + n)?);
        cx.bytes(&O121, b, o, 5 + n)?;
        if cx.full() { let k = cx.nodes.len() - 1; let a = std::net::Ipv4Addr::from(a); label!(cx, k, "{} {a}/{w}-{r}", if w == 0 { "default:" } else { "" }); if w == 0 { label!(cx, k, " default-{r}"); } }
        o += 5 + n;
    }
    Ok(())
}
fn vi_class<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let mut o = 0; while o < b.len() { cx.be(&O124E, b, o, 4)?; cx.open(); let l = cx.be(&O124L, b, o + 4, 1)? as usize; let e = o + 5 + l; b.bytes(o + 5, l)?; let mut p = o + 5;
    while p < e { let n = b.u8(p)? as usize; let fits = p + 1 + n <= e; text!(cx, b, p, if fits { n + 1 } else { e - p }, "Vendor Class Data Item"); cx.open(); if fits { cx.be(&O124I, b, p, 1)?; if n > 0 { cx.bytes(&O124D, b, p + 1, n)?; } p += n + 1; } else { cx.bytes(&O124D, b, p, e - p)?; p = e; } cx.close(); }
    cx.close(); o = e; } Ok(()) }
fn vi_info<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let mut o = 0; while o < b.len() { cx.be(&O125E, b, o, 4)?; o += 5 + b.u8(o + 4)? as usize; } Ok(()) }
fn lq_status<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.be(&O151, b, 0, 1)?; if b.len() > 1 { cx.str(&O151M, b, 1, b.len() - 1)?; } Ok(()) }
fn pcp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { let mut o = 0; while o < b.len() { text!(cx, b, o, 1, "PCP server list"); cx.open(); let l = cx.be(&O158L, b, o, 1)? as usize; let n = l / 4; for i in 0..n { cx.ip4(&O158A, b, o + 1 + 4 * i)?; } cx.close(); o += 1 + 4 * n.max(1); } Ok(()) }
fn rdnss<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.flags(b, 0, 1, &[(&O146R, 0xfc), (&O146P, 3)])?; cx.ip4(&O146A, b, 1)?; cx.ip4(&O146B, b, 5)?;
    let mut o = 9; while o < b.len() { let (s, l, _) = dns::name(cx, b, o)?; if l == 0 { return Err(Short); } cx.add(&O146D, b, o, l, Value::S(s)); o += l; }
    Ok(())
}
fn vendor_pxe<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let mut o = 0;
    while o < b.len() {
        let t = b.u8(o)?;
        if t == 0 { cx.be(&PX_PAD, b, o, 1)?; o += 1; continue; }
        if t == 255 { cx.be(&PX_END, b, o, 1)?; o += 1; continue; }
        let l = b.u8(o + 1)? as usize; let p = o + 2; b.bytes(p, l)?;
        let k = cx.add(&PX_S, b, o, 2 + l, Value::U(t as u64)); label!(cx, k, "Option 43 Suboption: ({t}) {}", PX_S.lookup(t as u64).unwrap_or("Unknown"));
        cx.open(); cx.be(&O_SL, b, o + 1, 1)?;
        match t {
            1 | 7 if l == 4 => { cx.ip4(if t == 1 { &PX_IP } else { &PX_MC }, b, p)?; }
            2 | 3 if l == 2 => { cx.le(if t == 2 { &PX_CP } else { &PX_SP }, b, p, 2)?; }
            4 | 5 if l == 1 => { cx.be(if t == 4 { &PX_TO } else { &PX_DL }, b, p, 1)?; }
            6 if l == 1 => { cx.be(&PX_DC, b, p, 1)?; cx.open(); cx.flags(b, p, 1, &[(&PX_D1, 1), (&PX_D2, 2), (&PX_D3, 4), (&PX_D4, 8)])?; cx.close(); }
            8 => { cx.bytes(&PX_BS, b, p, l)?; cx.open(); let mut i = p; while i < p + l { cx.be(&PX_BT, b, i, 2)?; let n = cx.be(&PX_BC, b, i + 2, 1)? as usize; for j in 0..n { cx.ip4(&PX_BI, b, i + 3 + 4 * j)?; } i += 3 + 4 * n; } cx.close(); }
            9 => { cx.bytes(&PX_BM, b, p, l)?; cx.open(); let mut i = p; while i < p + l { cx.be(&PX_MT, b, i, 2)?; let n = cx.be(&PX_ML, b, i + 2, 1)? as usize; cx.str(&PX_MD, b, i + 3, n)?; i += 3 + n; } cx.close(); }
            10 if l > 0 => { cx.bytes(&PX_MP, b, p, l)?; cx.open(); cx.be(&PX_MPT, b, p, 1)?; cx.str(&PX_MPP, b, p + 1, l - 1)?; cx.close(); }
            11 => { cx.bytes(&PX_MA, b, p, l)?; } 12 => { cx.bytes(&PX_CR, b, p, l)?; }
            71 if l == 4 => { cx.bytes(&PX_I, b, p, l)?; cx.open(); cx.be(&PX_IT, b, p, 2)?; cx.bytes(&PX_IL, b, p + 2, 2)?; cx.close(); }
            _ => {}
        }
        cx.close(); o = p + l;
    }
    Ok(())
}
fn portparams<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.be(&O159O, b, 0, 1)?; cx.be(&O159L, b, 1, 1)?; cx.bytes(&O159P, b, 2, 2)?; Ok(()) }
fn sixrd<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.be(&O212M, b, 0, 1)?; cx.be(&O212L, b, 1, 1)?; cx.ip6(&O212P, b, 2)?; for o in (18..b.len()).step_by(4) { cx.ip4(&O212R, b, o)?; } Ok(()) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn table_sorted() { assert!(OPTS.windows(2).all(|w| w[0].0 < w[1].0)); assert_eq!(opt_name(53), Some("DHCP Message Type")); assert_eq!(opt_name(230), Some("Private")); }
    #[test] fn label_names() { assert_eq!(labels(b"\x03foo\x01a\0x", 0).unwrap(), ("foo.a".into(), 7)); assert_eq!(labels(b"\x03foo", 0).unwrap().0, "foo"); assert!(labels(b"\x09foo", 0).is_err() && labels(b"\xc0\0", 0).is_err()); }
}
