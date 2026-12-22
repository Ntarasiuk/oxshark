//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE];
