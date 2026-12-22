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

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &http::MODULE, &http2::MODULE, &websocket::MODULE, &media::MODULE];
