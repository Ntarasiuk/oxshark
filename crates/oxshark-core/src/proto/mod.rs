//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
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

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &tls::MODULE, &x509::MODULE, &dtls::MODULE, &quic::MODULE, &http3::MODULE, &ssh::MODULE, &wireguard::MODULE, &openvpn::MODULE, &isakmp::MODULE];
