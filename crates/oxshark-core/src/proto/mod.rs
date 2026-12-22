//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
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
pub mod text;
pub mod voip;
pub mod xmpp;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &dns::MODULE, &ber::MODULE, &dhcp::MODULE, &dhcpv6::MODULE, &diameter::MODULE, &diameter::ATTR_MODULE, &radius::MODULE, &radius::ATTR_MODULE, &tacacs::MODULE, &stun::MODULE, &sflow::MODULE, &cflow::MODULE, &kerberos::MODULE, &kerberos::FLAG_MODULE, &ldap::MODULE, &monitor::MODULE, &netbios::MODULE, &ntp::MODULE, &rip::MODULE, &snmp::MODULE, &simple::MODULE, &teredo::MODULE, &text::MODULE, &mail::MODULE, &rtp::MODULE, &sip::MODULE, &sip::HDR_MODULE, &voip::MODULE, &voip::P1, &voip::P2, &voip::P3, &voip::P4, &xmpp::MODULE];
