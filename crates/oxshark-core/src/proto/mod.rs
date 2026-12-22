//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
pub mod appkit;
pub mod dns;
pub mod ber;
pub mod dhcp;
pub mod dhcpv6;
pub mod kerberos;
pub mod ldap;
pub mod netbios;
pub mod ntp;
pub mod rip;
pub mod snmp;
pub mod simple;
pub mod teredo;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &dns::MODULE, &ber::MODULE, &dhcp::MODULE, &dhcpv6::MODULE, &kerberos::MODULE, &kerberos::FLAG_MODULE, &ldap::MODULE, &netbios::MODULE, &ntp::MODULE, &rip::MODULE, &snmp::MODULE, &simple::MODULE, &teredo::MODULE];
