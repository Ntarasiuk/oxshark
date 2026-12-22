//! Protocol dissectors, one module per family.
use crate::dissect::Module;
pub mod frame;
pub mod link;
pub mod ip;
pub mod transport;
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
pub mod usb;
pub mod iot;
pub mod scada;
pub mod fieldbus;
pub mod building;

pub static MODULES: &[&Module] = &[&frame::MODULE, &link::MODULE, &ip::MODULE, &transport::MODULE, &tunnel::MODULE, &gtp::MODULE, &fhrp::MODULE, &pim::MODULE, &ospf::MODULE, &bgp::MODULE, &isis::MODULE, &rsvp::MODULE, &exported::MODULE, &l2ctl::MODULE, &ptp::MODULE, &openflow::MODULE, &wifi::MODULE, &wpan::MODULE, &bluetooth::MODULE, &usb::MODULE, &iot::MODULE, &scada::MODULE, &fieldbus::MODULE, &building::MODULE];
