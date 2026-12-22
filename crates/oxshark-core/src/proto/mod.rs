//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
pub mod common;
pub mod winauth;
pub mod dcerpc;
pub mod smb;
pub mod smb2;
pub mod rpc;
pub mod storage;
pub mod remote;
pub mod sql;
pub mod nosql;
pub mod tds;
pub mod store;
pub mod msg;
pub mod p2p;
pub mod apps;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE,
    &winauth::MODULE, &dcerpc::MODULE, &smb::MODULE, &smb2::MODULE, &rpc::MODULE, &storage::MODULE, &remote::MODULE, &sql::MODULE, &nosql::MODULE, &tds::MODULE, &store::MODULE, &msg::MODULE, &p2p::MODULE, &apps::MODULE];
