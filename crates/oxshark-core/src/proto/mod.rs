//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
pub mod appkit;
pub mod dns;
pub mod netbios;
pub mod ntp;
pub mod rip;
pub mod simple;
pub mod teredo;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &dns::MODULE, &netbios::MODULE, &ntp::MODULE, &rip::MODULE, &simple::MODULE, &teredo::MODULE];
