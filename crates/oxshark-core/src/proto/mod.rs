//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
pub mod records;
pub mod http;
pub mod http2;
pub mod websocket;
pub mod media;
pub mod crypt;
pub mod dtls;
pub mod http3;
pub mod http3_tables;
pub mod isakmp;
pub mod openvpn;
pub mod quic;
pub mod ssh;
pub mod tls;
pub mod tls_hs;
pub mod tls_tables;
pub mod wireguard;
pub mod x509;
pub mod appkit;
pub mod diameter;
pub mod dns;
pub mod attrs;
pub mod ber;
pub mod dhcp;
pub mod dhcpv6;
pub mod kerberos;
pub mod ldap;
pub mod mail;
pub mod monitor;
pub mod netbios;
pub mod ntp;
pub mod radius;
pub mod rip;
pub mod snmp;
pub mod rtp;
pub mod simple;
pub mod sip;
pub mod cflow;
pub mod sflow;
pub mod stun;
pub mod tacacs;
pub mod teredo;
pub mod util;
pub mod tunnel;
pub mod gtp;
pub mod fhrp;
pub mod pim;
pub mod ospf;
pub mod bgp;
pub mod isis;
pub mod rsvp;
pub mod exported;
pub mod l2ctl;
pub mod ptp;
pub mod openflow;
pub mod wifi;
pub mod wpan;
pub mod bluetooth;
pub mod common;
pub mod winauth;
pub mod dcerpc;
pub mod smb;
pub mod smb2;
pub mod rpc;
pub mod storage;
pub mod remote;
pub mod text;
pub mod voip;
pub mod xmpp;
pub mod usb;
pub mod iot;
pub mod scada;
pub mod fieldbus;
pub mod sql;
pub mod nosql;
pub mod tds;
pub mod store;
pub mod msg;
pub mod p2p;
pub mod building;
pub mod apps;

pub static MODULES: &[&Module] = &[
    &frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE, &records::MODULE, &http::MODULE, &http2::MODULE, &websocket::MODULE,
    &media::MODULE, &tls::MODULE, &x509::MODULE, &dtls::MODULE, &quic::MODULE, &http3::MODULE, &ssh::MODULE, &wireguard::MODULE,
    &openvpn::MODULE, &isakmp::MODULE, &dns::MODULE, &ber::MODULE, &dhcp::MODULE, &dhcpv6::MODULE, &diameter::MODULE, &radius::MODULE,
    &tacacs::MODULE, &stun::MODULE, &sflow::MODULE, &cflow::MODULE, &kerberos::MODULE, &ldap::MODULE, &monitor::MODULE, &netbios::MODULE,
    &ntp::MODULE, &rip::MODULE, &snmp::MODULE, &simple::MODULE, &teredo::MODULE, &tunnel::MODULE, &gtp::MODULE, &fhrp::MODULE,
    &pim::MODULE, &ospf::MODULE, &bgp::MODULE, &isis::MODULE, &rsvp::MODULE, &exported::MODULE, &l2ctl::MODULE, &ptp::MODULE,
    &openflow::MODULE, &wifi::MODULE, &wpan::MODULE, &bluetooth::MODULE, &winauth::MODULE, &dcerpc::MODULE, &smb::MODULE, &smb2::MODULE,
    &rpc::MODULE, &storage::MODULE, &remote::MODULE, &text::MODULE, &mail::MODULE, &rtp::MODULE, &sip::MODULE, &voip::MODULE,
    &xmpp::MODULE, &usb::MODULE, &iot::MODULE, &scada::MODULE, &fieldbus::MODULE, &sql::MODULE, &nosql::MODULE, &tds::MODULE,
    &store::MODULE, &msg::MODULE, &p2p::MODULE, &building::MODULE, &apps::MODULE,
];
