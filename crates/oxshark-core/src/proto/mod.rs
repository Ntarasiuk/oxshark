//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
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
pub mod monitor;
pub mod netbios;
pub mod ntp;
pub mod radius;
pub mod rip;
pub mod snmp;
pub mod simple;
pub mod cflow;
pub mod sflow;
pub mod stun;
pub mod tacacs;
pub mod teredo;

pub static MODULES: &[&Module] = &[
    &frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE, &http::MODULE, &http2::MODULE, &websocket::MODULE, &media::MODULE,
    &tls::MODULE, &x509::MODULE, &dtls::MODULE, &quic::MODULE, &http3::MODULE, &ssh::MODULE, &wireguard::MODULE, &openvpn::MODULE,
    &isakmp::MODULE, &dns::MODULE, &ber::MODULE, &dhcp::MODULE, &dhcpv6::MODULE, &diameter::MODULE, &radius::MODULE, &tacacs::MODULE,
    &stun::MODULE, &sflow::MODULE, &cflow::MODULE, &kerberos::MODULE, &ldap::MODULE, &monitor::MODULE, &netbios::MODULE, &ntp::MODULE,
    &rip::MODULE, &snmp::MODULE, &simple::MODULE, &teredo::MODULE,
];
