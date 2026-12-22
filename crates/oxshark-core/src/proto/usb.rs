//! USB (Linux usbmon and USBPcap captures, descriptors, mass storage) and CAN / CAN FD.
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    USB_TRANSFER_FLAGS_SHORT_NOT_OK = boolean("usb.transfer_flags.short_not_ok", "Short not OK");
    USB_TRANSFER_FLAGS_ISO_ASAP = boolean("usb.transfer_flags.iso_asap", "ISO ASAP");
    USB_TRANSFER_FLAGS_NO_TRANSFER_DMA_MAP = boolean("usb.transfer_flags.no_transfer_dma_map", "No transfer DMA map");
    USB_TRANSFER_FLAGS_NO_FSBR = boolean("usb.transfer_flags.no_fsbr", "No FSBR");
    USB_TRANSFER_FLAGS_ZERO_PACKET = boolean("usb.transfer_flags.zero_packet", "Zero Packet");
    USB_TRANSFER_FLAGS_NO_INTERRUPT = boolean("usb.transfer_flags.no_interrupt", "No Interrupt");
    USB_TRANSFER_FLAGS_FREE_BUFFER = boolean("usb.transfer_flags.free_buffer", "Free Buffer");
    USB_TRANSFER_FLAGS_DIR_IN = boolean("usb.transfer_flags.dir_in", "Dir IN");
    USB_TRANSFER_FLAGS_DMA_MAP_SINGLE = boolean("usb.transfer_flags.dma_map_single", "DMA Map Single");
    USB_TRANSFER_FLAGS_DMA_MAP_PAGE = boolean("usb.transfer_flags.dma_map_page", "DMA Map Page");
    USB_TRANSFER_FLAGS_DMA_MAP_SG = boolean("usb.transfer_flags.dma_map_sg", "DMA Map SG");
    USB_TRANSFER_FLAGS_MAP_LOCAL = boolean("usb.transfer_flags.map_local", "Map Local");
    USB_TRANSFER_FLAGS_SETUP_MAP_SINGLE = boolean("usb.transfer_flags.setup_map_single", "Setup Map Single");
    USB_TRANSFER_FLAGS_SETUP_MAP_LOCAL = boolean("usb.transfer_flags.setup_map_local", "Setup Map Local");
    USB_TRANSFER_FLAGS_DMA_SG_COMBINED = boolean("usb.transfer_flags.dma_sg_combined", "DMA S-G Combined");
    USB_TRANSFER_FLAGS_ALIGNED_TEMP_BUFFER = boolean("usb.transfer_flags.aligned_temp_buffer", "Aligned Temp Buffer");
    USB_ENDPOINT_ADDRESS_DIRECTION = uint("usb.endpoint_address.direction", "Direction").vals(&[(0, "OUT"), (1, "IN")]);
    USB_ENDPOINT_ADDRESS_NUMBER = uint("usb.endpoint_address.number", "Endpoint number");
    USB_IRP_INFO_RESERVED = hex("usb.irp_info.reserved", "Reserved", 2);
    USB_IRP_INFO_DIRECTION = hex("usb.irp_info.direction", "Direction", 2).vals(&[(0, "FDO -> PDO"), (1, "PDO -> FDO")]);
    USB_BMREQUESTTYPE_DIRECTION = boolean("usb.bmRequestType.direction", "Direction").flag("Device-to-host", "Host-to-device");
    USB_BMREQUESTTYPE_TYPE = hex("usb.bmRequestType.type", "Type", 2).vals(&[(0, "Standard"), (1, "Class"), (2, "Vendor"), (3, "Reserved")]);
    USB_BMREQUESTTYPE_RECIPIENT = hex("usb.bmRequestType.recipient", "Recipient", 2).vals(&[(0, "Device"), (1, "Interface"), (2, "Endpoint"), (3, "Other")]);
    USB_CONFIGURATION_LEGACY10BUSPOWERED = boolean("usb.configuration.legacy10buspowered", "Must be 1");
    USB_CONFIGURATION_SELFPOWERED = boolean("usb.configuration.selfpowered", "Self-Powered");
    USB_CONFIGURATION_REMOTEWAKEUP = boolean("usb.configuration.remotewakeup", "Remote Wakeup");
    USB_BENDPOINTADDRESS_DIRECTION = boolean("usb.bEndpointAddress.direction", "Direction").flag("IN Endpoint", "OUT Endpoint");
    USB_BENDPOINTADDRESS_NUMBER = hex("usb.bEndpointAddress.number", "Endpoint Number", 2);
    USB_BMATTRIBUTES_TRANSFER = hex("usb.bmAttributes.transfer", "Transfertype", 2).vals(&[(0, "Control-Transfer"), (1, "Isochronous-Transfer"), (2, "Bulk-Transfer"), (3, "Interrupt-Transfer")]);
    USB_BMATTRIBUTES_SYNC = hex("usb.bmAttributes.sync", "Synchronisationtype", 2);
    USB_BMATTRIBUTES_BEHAVIOUR = hex("usb.bmAttributes.behaviour", "Behaviourtype", 2);
    USB_WMAXPACKETSIZE_SLOTS = uint("usb.wMaxPacketSize.slots", "Transactions per microframe");
    USB_WMAXPACKETSIZE_SIZE = uint("usb.wMaxPacketSize.size", "Maximum Packet Size");
    USBMS_DCBWTARGET = uint("usbms.dCBWTarget", "Target").disp(Disp::HexDec(2));
    USBMS_DCBWLUN = hex("usbms.dCBWLUN", "LUN", 2);
    USBMS_DCBWCBLENGTH = hex("usbms.dCBWCBLength", "CDB Length", 2);
    CANXL_FLAGS_SEC = boolean("canxl.flags.sec", "Simple Extended Content").flag("True", "False");
    CANXL_FLAGS_RRS = boolean("canxl.flags.rrs", "Remote Request Substitution").flag("True", "False");
    CANXL_FLAGS_XL = boolean("canxl.flags.xl", "XL Frame").flag("True", "False");
    CANFD_FLAGS_BRS = boolean("canfd.flags.brs", "Bit Rate Setting");
    CANFD_FLAGS_ESI = boolean("canfd.flags.esi", "Error Message Flag");
    CANFD_FLAGS_FDF = boolean("canfd.flags.fdf", "FD Frame");
    CAN_ERR_CTRL_RX_OVERFLOW = boolean("can.err.ctrl.rx_overflow", "RX buffer overflow");
    CAN_ERR_CTRL_TX_OVERFLOW = boolean("can.err.ctrl.tx_overflow", "TX buffer overflow");
    CAN_ERR_CTRL_RX_WARNING = boolean("can.err.ctrl.rx_warning", "Reached warning level for RX errors");
    CAN_ERR_CTRL_TX_WARNING = boolean("can.err.ctrl.tx_warning", "Reached warning level for TX errors");
    CAN_ERR_CTRL_RX_PASSIVE = boolean("can.err.ctrl.rx_passive", "Reached error passive status RX");
    CAN_ERR_CTRL_TX_PASSIVE = boolean("can.err.ctrl.tx_passive", "Reached error passive status TX");
    CAN_ERR_CTRL_ACTIVE = boolean("can.err.ctrl.active", "Recovered to error active state");
    CAN_ERR_PROT_TYPE_BIT = boolean("can.err.prot.type.bit", "Single bit error");
    CAN_ERR_PROT_TYPE_FORM = boolean("can.err.prot.type.form", "Frame format error");
    CAN_ERR_PROT_TYPE_STUFF = boolean("can.err.prot.type.stuff", "Bit stuffing error");
    CAN_ERR_PROT_TYPE_BIT0 = boolean("can.err.prot.type.bit0", "Unable to send dominant bit");
    CAN_ERR_PROT_TYPE_BIT1 = boolean("can.err.prot.type.bit1", "Unable to send recessive bit");
    CAN_ERR_PROT_TYPE_OVERLOAD = boolean("can.err.prot.type.overload", "Bus overload");
    CAN_ERR_PROT_TYPE_ACTIVE = boolean("can.err.prot.type.active", "Active error announcement");
    CAN_ERR_PROT_TYPE_TX = boolean("can.err.prot.type.tx", "Error occurred on transmission");
    CAN_ERR_TRX_CANH = uint("can.err.trx.canh", "Transceiver CANH status");
    CAN_ERR_TRX_CANL = uint("can.err.trx.canl", "Transceiver CANL status");
    USB_URB_ID = hex("usb.urb_id", "URB id", 16);
    USB_TRANSFER_TYPE = hex("usb.transfer_type", "URB transfer type", 2).vals(&[(0, "URB_ISOCHRONOUS"), (1, "URB_INTERRUPT"), (2, "URB_CONTROL"), (3, "URB_BULK"), (0xfe, "IRP_INFO"), (0xff, "Unknown")]);
    USB_BUS_ID = uint("usb.bus_id", "URB bus id");
    USB_SETUP_FL = uint("usb.setup_flag", "Device setup request").disp(Disp::Char);
    USB_DATA_FL = uint("usb.data_flag", "Data").disp(Disp::Char);
    USB_URB_TS_SEC = uint("usb.urb_ts_sec", "URB sec");
    USB_URB_TS_USEC = uint("usb.urb_ts_usec", "URB usec");
    USB_URB_STATUS = int("usb.urb_status", "URB status");
    USB_URB_LEN = uint("usb.urb_len", "URB length [bytes]");
    USB_DATA_LEN = uint("usb.data_len", "Data length [bytes]");
    USB_INTERVAL = uint("usb.interval", "Interval");
    USB_START_FRAME = uint("usb.start_frame", "Start frame");
    USB_COPY_OF_TRANSFER_FLAGS = hex("usb.copy_of_transfer_flags", "Copy of Transfer Flags", 8);
    USB_ISO_NUMDESC = uint("usb.iso.numdesc", "Number of ISO descriptors");
    USB_DATA_FRAGMENT = bytes("usb.data_fragment", "Data Fragment");
    USB_ISO_ERROR_COUNT = uint("usb.iso.error_count", "ISO error count");
    USB_ISO_ISO_STATUS = int("usb.iso.iso_status", "Status");
    USB_ISO_ISO_OFF = uint("usb.iso.iso_off", "Offset [bytes]");
    USB_ISO_ISO_LEN = uint("usb.iso.iso_len", "Length [bytes]");
    USB_ISO_PAD = hex("usb.iso.pad", "Padding", 8);
    USB_USBPCAP_HEADER_LEN = uint("usb.usbpcap_header_len", "USBPcap pseudoheader length");
    USB_IRP_ID = hex("usb.irp_id", "IRP ID", 16);
    USB_USBD_STATUS = hex("usb.usbd_status", "IRP USBD_STATUS", 8);
    USB_FUNCTION = hex("usb.function", "URB Function", 4);
    USB_IRP_INFO = hex("usb.irp_info", "IRP information", 2);
    USB_CONTROL_STAGE = uint("usb.control_stage", "Control transfer stage").vals(&[(0, "Setup"), (1, "Data"), (2, "Status"), (3, "Complete")]);
    USB_ISO_DATA = bytes("usb.iso.data", "ISO Data");
    USB_BMREQUESTTYPE = hex("usb.bmRequestType", "bmRequestType", 2);
    USB_SETUP_BREQUEST_X = uint("usb.setup.bRequest", "bRequest");
    USB_SETUP_WVALUE = hex("usb.setup.wValue", "wValue", 4);
    USB_SETUP_WLENGTH = uint("usb.setup.wLength", "wLength");
    USB_SETUP_BREQUEST = uint("usb.setup.bRequest", "bRequest").vals(&[(0, "GET STATUS"), (1, "CLEAR FEATURE"), (3, "SET FEATURE"), (5, "SET ADDRESS"), (6, "GET DESCRIPTOR"), (7, "SET DESCRIPTOR"), (8, "GET CONFIGURATION"), (9, "SET CONFIGURATION"), (0xa, "GET INTERFACE"), (0xb, "SET INTERFACE"), (0xc, "SYNCH FRAME"), (0x30, "SET SEL"), (0x31, "SET ISOCH DELAY")]);
    USB_DESCRIPTORINDEX = hex("usb.DescriptorIndex", "Descriptor Index", 2);
    USB_BDESCRIPTORTYPE = hex("usb.bDescriptorType", "bDescriptorType", 2).vals(&[(1, "DEVICE"), (2, "CONFIGURATION"), (3, "STRING"), (4, "INTERFACE"), (5, "ENDPOINT"), (6, "DEVICE QUALIFIER"), (7, "OTHER SPEED CONFIGURATION"), (8, "INTERFACE POWER"), (9, "OTG"), (0xa, "DEBUG"), (0xb, "INTERFACE ASSOCIATION"), (0xf, "BOS"), (0x10, "DEVICE CAPABILITY"), (0x21, "HID"), (0x22, "HID Report"), (0x24, "CS_INTERFACE"), (0x25, "CS_ENDPOINT"), (0x30, "SUPERSPEED USB ENDPOINT COMPANION")]);
    USB_LANGUAGEID = hex("usb.LanguageId", "Language Id", 4).vals(&[(0, "no language specified"), (0x409, "English (United States)")]);
    USB_BCONFIGURATIONVALUE = uint("usb.bConfigurationValue", "bConfigurationValue");
    USB_BALTERNATESETTING = uint("usb.bAlternateSetting", "bAlternateSetting");
    USB_SETUP_WINTERFACE = uint("usb.setup.wInterface", "wInterface");
    USB_CONTROL_RESPONSE = bytes("usb.control.Response", "CONTROL response data");
    USB_BLENGTH = uint("usb.bLength", "bLength");
    USB_BCDUSB = hex("usb.bcdUSB", "bcdUSB", 4);
    USB_BDEVICECLASS = hex("usb.bDeviceClass", "bDeviceClass", 2).vals(&[(0, "Device"), (1, "Audio"), (2, "Communications and CDC Control"), (3, "HID"), (5, "Physical"), (6, "Imaging"), (7, "Printer"), (8, "Mass Storage"), (9, "Hub"), (0xa, "CDC-Data"), (0xb, "Smart Card"), (0xd, "Content Security"), (0xe, "Video"), (0xf, "Personal Healthcare"), (0x10, "Audio/Video Devices"), (0xdc, "Diagnostic Device"), (0xe0, "Wireless Controller"), (0xef, "Miscellaneous"), (0xfe, "Application Specific"), (0xff, "Vendor Specific")]);
    USB_BDEVICESUBCLASS = uint("usb.bDeviceSubClass", "bDeviceSubClass");
    USB_BDEVICEPROTOCOL = uint("usb.bDeviceProtocol", "bDeviceProtocol");
    USB_BMAXPACKETSIZE0 = uint("usb.bMaxPacketSize0", "bMaxPacketSize0");
    USB_IDVENDOR = hex("usb.idVendor", "idVendor", 4);
    USB_IDPRODUCT = hex("usb.idProduct", "idProduct", 4);
    USB_BCDDEVICE = hex("usb.bcdDevice", "bcdDevice", 4);
    USB_IMANUFACTURER = uint("usb.iManufacturer", "iManufacturer");
    USB_IPRODUCT = uint("usb.iProduct", "iProduct");
    USB_ISERIALNUMBER = uint("usb.iSerialNumber", "iSerialNumber");
    USB_BNUMCONFIGURATIONS = uint("usb.bNumConfigurations", "bNumConfigurations");
    USB_WTOTALLENGTH = uint("usb.wTotalLength", "wTotalLength");
    USB_BNUMINTERFACES = uint("usb.bNumInterfaces", "bNumInterfaces");
    USB_ICONFIGURATION = uint("usb.iConfiguration", "iConfiguration");
    USB_CONFIGURATION_BMATTRIBUTES = hex("usb.configuration.bmAttributes", "Configuration bmAttributes", 2);
    USB_WLANGID = hex("usb.wLANGID", "wLANGID", 4);
    USB_BINTERFACENUMBER = uint("usb.bInterfaceNumber", "bInterfaceNumber");
    USB_BNUMENDPOINTS = uint("usb.bNumEndpoints", "bNumEndpoints");
    USB_BINTERFACECLASS = hex("usb.bInterfaceClass", "bInterfaceClass", 2).vals(&[(0, "Device"), (1, "Audio"), (2, "Communications and CDC Control"), (3, "HID"), (5, "Physical"), (6, "Imaging"), (7, "Printer"), (8, "Mass Storage"), (9, "Hub"), (0xa, "CDC-Data"), (0xb, "Smart Card"), (0xd, "Content Security"), (0xe, "Video"), (0xf, "Personal Healthcare"), (0x10, "Audio/Video Devices"), (0xdc, "Diagnostic Device"), (0xe0, "Wireless Controller"), (0xef, "Miscellaneous"), (0xfe, "Application Specific"), (0xff, "Vendor Specific")]);
    USB_BINTERFACESUBCLASS = hex("usb.bInterfaceSubClass", "bInterfaceSubClass", 2);
    USB_BINTERFACEPROTOCOL = hex("usb.bInterfaceProtocol", "bInterfaceProtocol", 2);
    USB_IINTERFACE = uint("usb.iInterface", "iInterface");
    USB_BENDPOINTADDRESS = hex("usb.bEndpointAddress", "bEndpointAddress", 2);
    USB_BMATTRIBUTES = hex("usb.bmAttributes", "bmAttributes", 2);
    USB_WMAXPACKETSIZE = uint("usb.wMaxPacketSize", "wMaxPacketSize");
    USB_BINTERVAL = uint("usb.bInterval", "bInterval");
    USB_BFIRSTINTERFACE = uint("usb.bFirstInterface", "bFirstInterface");
    USB_BINTERFACECOUNT = uint("usb.bInterfaceCount", "bInterfaceCount");
    USB_BFUNCTIONCLASS = hex("usb.bFunctionClass", "bFunctionClass", 2);
    USB_BFUNCTIONSUBCLASS = hex("usb.bFunctionSubClass", "bFunctionSubClass", 2);
    USB_BFUNCTIONPROTOCOL = hex("usb.bFunctionProtocol", "bFunctionProtocol", 2);
    USB_IFUNCTION = uint("usb.iFunction", "iFunction");
    USBMS_DCBWSIGNATURE = hex("usbms.dCBWSignature", "Signature", 8);
    USBMS_DCBWTAG = hex("usbms.dCBWTag", "Tag", 8);
    USBMS_DCBWDATATRANSFERLENGTH = uint("usbms.dCBWDataTransferLength", "DataTransferLength");
    USBMS_DCBWFLAGS = hex("usbms.dCBWFlags", "Flags", 2);
    USBMS_DCSWSIGNATURE = hex("usbms.dCSWSignature", "Signature", 8);
    USBMS_DCSWDATARESIDUE = uint("usbms.dCSWDataResidue", "DataResidue");
    USBMS_DCSWSTATUS = hex("usbms.dCSWStatus", "Status", 2).vals(&[(0, "Command Passed"), (1, "Command Failed"), (2, "Phase Error")]);
    CANXL_SDU_TYPE = hex("canxl.sdu_type", "SDU type", 2).vals(&[(1, "Content-based Addressing"), (3, "CAN CC/CAN FD"), (4, "IEEE 802.3 (MAC frame), tunneled"), (5, "IEEE 802.3 (MAC frame), mapped")]);
    CANXL_LEN = uint("canxl.len", "Frame-Length");
    CANXL_ACCEPTANCE_FIELD = uint("canxl.acceptance_field", "Acceptance field").disp(Disp::DecHex(8));
    CAN_PADDING = bytes("can.padding", "Padding");
    CAN_LEN = uint("can.len", "Frame-Length");
    CAN_RESERVED = bytes("can.reserved", "Reserved");
    CAN_LEN8DLC = uint("can.len8dlc", "Len 8 DLC");
    CAN_ERR_LOSTARB_BITNUM = uint("can.err.lostarb.bitnum", "Lost arbitration in bit number");
    CAN_ERR_PROT_LOCATION = uint("can.err.prot.location", "Protocol error location");
    USB = proto("usb", "USB", "USB");
    CAN = proto("can", "Controller Area Network", "CAN");
    USBMS = proto("usbms", "USB Mass Storage", "USBMS");
    USB_SRC = string("usb.src", "Source");
    USB_ADDR = string("usb.addr", "Source or Destination");
    USB_DST = string("usb.dst", "Destination");
    USB_URB_T = uint("usb.urb_type", "URB type").disp(Disp::Char);
    USB_DEVICE_ADDRESS = uint("usb.device_address", "Device");
    USB_ENDPOINT_ADDRESS = hex("usb.endpoint_address", "Endpoint", 2);
    USB_SETUP_WINDEX = uint("usb.setup.wIndex", "wIndex").disp(Disp::DecHex(4));
    USB_CAPDATA = bytes("usb.capdata", "Leftover Capture Data");
    USB_BMAXPOWER = uint("usb.bMaxPower", "bMaxPower");
    USB_BSTRING = string("usb.bString", "bString");
    CANXL = proto("canxl", "Controller Area Network XL", "CANXL");
    CANXL_PRIORITY = uint("canxl.priority", "Priority");
    CANXL_VCID = uint("canxl.vcid", "VCID");
    CANFD = proto("canfd", "Controller Area Network FD", "CANFD");
    CAN_FLAGS_ERR = boolean("can.flags.err", "Error Message Flag").flag("True", "False");
    CAN_ERR_TX_TIMEOUT = boolean("can.err.tx_timeout", "Transmit timeout");
    CAN_ERR_LOSTARB = boolean("can.err.lostarb", "Lost arbitration");
    CAN_ERR_CTRL = boolean("can.err.ctrl", "Controller problems");
    CAN_ERR_PROT = boolean("can.err.prot", "Protocol violation");
    CAN_ERR_TRX = boolean("can.err.trx", "Transceiver status");
    CAN_ERR_ACK = boolean("can.err.ack", "No acknowledgment");
    CAN_ERR_BUSOFF = boolean("can.err.busoff", "Bus off");
    CAN_ERR_BUSERROR = boolean("can.err.buserror", "Bus error");
    CAN_ERR_RESTARTED = boolean("can.err.restarted", "Controller restarted");
    CAN_ERR_RESERVED = hex("can.err.reserved", "Reserved", 8);
    CAN_IDENT = uint("can.id", "ID");
    CAN_FLAGS_XTD = boolean("can.flags.xtd", "Extended Flag").flag("True", "False");
    CAN_FLAGS_RTR = boolean("can.flags.rtr", "Remote Transmission Request Flag").flag("True", "False");
    CAN_ERR_SPEC = string("can.err.ctrl_specific", "Controller specific data");
}
fn urbt(v: u64) -> &'static str { match v { 0x53 => "URB_SUBMIT", 0x43 => "URB_COMPLETE", 0x45 => "URB_ERROR", _ => "Unknown" } }

pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&USB, |cx, b| linux(cx, b, 48)).on(&[On(Dlt, 189)]), Dissector::new(&USB, |cx, b| linux(cx, b, 64)).on(&[On(Dlt, 220)]), Dissector::new(&USB, pcap).on(&[On(Dlt, 249)]), Dissector::new(&CAN, can).on(&[On(Dlt, 227)]), Dissector::new(&USBMS, |cx, b| { ms(cx, b); Ok(()) }),
] };

/// A top-level section heading that is not a protocol of its own.
fn top<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize, l: usize, s: &str) { text!(cx, b, o, l, "{s}"); let n = last(cx); if n != NOP { cx.nodes[n].depth = 0; } cx.open(); }
fn ends<'a>(cx: &mut Cx<'a>, bus: u16, dev: u16, ep: u8, up: bool) {
    let d = prefixed("", &format!("{bus}.{dev}.{}", ep & 15)); let (s, t) = if up { (d, "host") } else { ("host", d) }; cx.src = Addr::Text(s); cx.dst = Addr::Text(t);
    if cx.mode != Mode::Index { for (f, v, h) in [(&USB_SRC, s, false), (&USB_ADDR, s, true), (&USB_DST, t, false), (&USB_ADDR, t, true)] { let n = cx.gen(f, Value::S(v)); if h { cx.hide(n); } } }
}
fn linux<'a>(cx: &mut Cx<'a>, b: Buf<'a>, hl: usize) -> R {
    cx.layer(&USB, b, hl); let (ty, xf, ep, dev, bus) = (b.u8(8)?, b.u8(9)?, b.u8(10)?, b.u8(11)?, b.le16(12)?); let up = ty != b'S'; ends(cx, bus, dev as u16, ep, up);
    seq_le(cx, b, 0, &[(&USB_URB_ID, 8)])?; let n = cx.add(&USB_URB_T, b, 8, 1, Value::U(ty as u64)); label!(cx, n, "URB type: {} ('{}')", urbt(ty as u64), ty as char); seq(cx, b, 9, &[(&USB_TRANSFER_TYPE, 1)])?; epf(cx, b, 10)?; cx.be(&USB_DEVICE_ADDRESS, b, 11, 1)?; seq_le(cx, b, 12, &[(&USB_BUS_ID, 2), (&USB_SETUP_FL, 1), (&USB_DATA_FL, 1), (&USB_URB_TS_SEC, 8), (&USB_URB_TS_USEC, 4), (&USB_URB_STATUS, 4), (&USB_URB_LEN, 4), (&USB_DATA_LEN, 4)])?;
    let setup = b.u8(14)? == 0; let dl = b.le32(36)? as usize; let info = |cx: &mut Cx<'a>| info!(cx, "{} {}", name(&USB_TRANSFER_TYPE, xf as u64), if ep & 0x80 != 0 { "in" } else { "out" }); info(cx);
    let mut nd = 0; if hl == 64 { seq_le(cx, b, 48, &[(&USB_INTERVAL, 4), (&USB_START_FRAME, 4), (&USB_COPY_OF_TRANSFER_FLAGS, 4)])?; cx.open(); cx.flags_le(b, 56, 4, &[(&USB_TRANSFER_FLAGS_SHORT_NOT_OK, 0x1), (&USB_TRANSFER_FLAGS_ISO_ASAP, 0x2), (&USB_TRANSFER_FLAGS_NO_TRANSFER_DMA_MAP, 0x4), (&USB_TRANSFER_FLAGS_NO_FSBR, 0x20), (&USB_TRANSFER_FLAGS_ZERO_PACKET, 0x40), (&USB_TRANSFER_FLAGS_NO_INTERRUPT, 0x80), (&USB_TRANSFER_FLAGS_FREE_BUFFER, 0x100), (&USB_TRANSFER_FLAGS_DIR_IN, 0x200), (&USB_TRANSFER_FLAGS_DMA_MAP_SINGLE, 0x10000), (&USB_TRANSFER_FLAGS_DMA_MAP_PAGE, 0x20000), (&USB_TRANSFER_FLAGS_DMA_MAP_SG, 0x40000), (&USB_TRANSFER_FLAGS_MAP_LOCAL, 0x80000), (&USB_TRANSFER_FLAGS_SETUP_MAP_SINGLE, 0x100000), (&USB_TRANSFER_FLAGS_SETUP_MAP_LOCAL, 0x200000), (&USB_TRANSFER_FLAGS_DMA_SG_COMBINED, 0x400000), (&USB_TRANSFER_FLAGS_ALIGNED_TEMP_BUFFER, 0x800000)])?; cx.close(); seq_le(cx, b, 60, &[(&USB_ISO_NUMDESC, 4)])?; nd = b.le32(60)? as usize; }
    if setup && !up && xf == 2 { setup_pkt(cx, b.sub(40, 8))?; let r = b.at(hl); if r.len() > 0 && dl > 0 { seq(cx, r, 0, &[(&USB_DATA_FRAGMENT, r.len())])?; } return Ok(()); }
    let mut o = hl; if xf == 0 { seq_le(cx, b, 40, &[(&USB_ISO_ERROR_COUNT, 4), (&USB_ISO_NUMDESC, 4)])?; if hl == 64 { for _ in 0..nd.min(128) { if b.len() < o + 16 { break; } text!(cx, b, o, 16, "USB isodesc"); cx.open(); seq_le(cx, b, o, &[(&USB_ISO_ISO_STATUS, 4), (&USB_ISO_ISO_OFF, 4), (&USB_ISO_ISO_LEN, 4), (&USB_ISO_PAD, 4)])?; cx.close(); o += 16; } } }
    body(cx, b.at(o), xf, ep, up)
}
fn epf<'a>(cx: &mut Cx<'a>, b: Buf<'a>, o: usize) -> R { let e = b.u8(o)?; let n = cx.add(&USB_ENDPOINT_ADDRESS, b, o, 1, Value::U(e as u64)); append!(cx, n, ", Direction: {}", if e & 128 != 0 { "IN" } else { "OUT" }); cx.open(); cx.flags(b, o, 1, &[(&USB_ENDPOINT_ADDRESS_DIRECTION, 0x80), (&USB_ENDPOINT_ADDRESS_NUMBER, 0xf)])?; cx.close(); Ok(()) }
fn pcap<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let hl = b.le16(0)? as usize; cx.layer(&USB, b, hl); let (inf, bus, dev, ep, xf) = (b.u8(16)?, b.le16(17)?, b.le16(19)?, b.u8(21)?, b.u8(22)?); let up = inf & 1 != 0; ends(cx, bus, dev, ep, up);
    seq_le(cx, b, 0, &[(&USB_USBPCAP_HEADER_LEN, 2), (&USB_IRP_ID, 8), (&USB_USBD_STATUS, 4), (&USB_FUNCTION, 2), (&USB_IRP_INFO, 1)])?; cx.open(); cx.flags(b, 16, 1, &[(&USB_IRP_INFO_RESERVED, 0xfe), (&USB_IRP_INFO_DIRECTION, 0x1)])?; cx.close(); seq_le(cx, b, 17, &[(&USB_BUS_ID, 2)])?; cx.le(&USB_DEVICE_ADDRESS, b, 19, 2)?; epf(cx, b, 21)?; seq_le(cx, b, 22, &[(&USB_TRANSFER_TYPE, 1), (&USB_DATA_LEN, 4)])?;
    info!(cx, "{} {}", name(&USB_TRANSFER_TYPE, xf as u64), if ep & 0x80 != 0 { "in" } else { "out" }); let r = b.at(hl);
    if xf == 2 { let st = b.u8(27)?; seq(cx, b, 27, &[(&USB_CONTROL_STAGE, 1)])?; if st == 0 { setup_pkt(cx, r.sub(0, 8))?; let d = r.at(8); if d.len() > 0 { seq(cx, d, 0, &[(&USB_DATA_FRAGMENT, d.len())])?; } return Ok(()); } }
    if xf == 0 { if r.len() > 0 { seq(cx, r, 0, &[(&USB_ISO_DATA, r.len())])?; } return Ok(()); } body(cx, r, xf, ep, up)
}
fn setup_pkt<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (rt, rq) = (b.u8(0)?, b.u8(1)?); top(cx, b, 0, 8, "Setup Data"); seq(cx, b, 0, &[(&USB_BMREQUESTTYPE, 1)])?; cx.open(); cx.flags(b, 0, 1, &[(&USB_BMREQUESTTYPE_DIRECTION, 0x80), (&USB_BMREQUESTTYPE_TYPE, 0x60), (&USB_BMREQUESTTYPE_RECIPIENT, 0x1f)])?; cx.close();
    if rt & 0x60 != 0 { if rt == 0xa1 && rq == 0xfe || rt == 0x21 && rq == 0xff { seq(cx, b, 1, &[(&USB_SETUP_BREQUEST_X, 1)])?; info!(cx, "{} Request", if rq == 0xfe { "GET MAX LUN" } else { "RESET" }); } else { seq(cx, b, 1, &[(&USB_SETUP_BREQUEST_X, 1)])?; } seq_le(cx, b, 2, &[(&USB_SETUP_WVALUE, 2)])?; cx.le(&USB_SETUP_WINDEX, b, 4, 2)?; seq_le(cx, b, 6, &[(&USB_SETUP_WLENGTH, 2)])?; cx.close(); return Ok(()); }
    seq(cx, b, 1, &[(&USB_SETUP_BREQUEST, 1)])?; match USB_SETUP_BREQUEST.lookup(rq as u64) { Some(s) => info!(cx, "{s} Request"), None => info!(cx, "Unknown type {rq:x} Request") }
    match rq { 6 | 7 => { let t = b.u8(3)?; seq(cx, b, 2, &[(&USB_DESCRIPTORINDEX, 1), (&USB_BDESCRIPTORTYPE, 1)])?; seq_le(cx, b, 4, &[(&USB_LANGUAGEID, 2)])?; match USB_BDESCRIPTORTYPE.lookup(t as u64) { Some(s) => info_add!(cx, " {s}"), None => info_add!(cx, " Unknown type {t:x}") } } 9 => { seq(cx, b, 2, &[(&USB_BCONFIGURATIONVALUE, 1)])?; cx.le(&USB_SETUP_WINDEX, b, 4, 2)?; } 0x0a | 0x0b => { if rq == 10 { seq_le(cx, b, 2, &[(&USB_SETUP_WVALUE, 2)])?; } else { seq(cx, b, 2, &[(&USB_BALTERNATESETTING, 1)])?; } seq_le(cx, b, 4, &[(&USB_SETUP_WINTERFACE, 2)])?; } _ => { seq_le(cx, b, 2, &[(&USB_SETUP_WVALUE, 2)])?; cx.le(&USB_SETUP_WINDEX, b, 4, 2)?; } }
    seq_le(cx, b, 6, &[(&USB_SETUP_WLENGTH, 2)])?; cx.close(); Ok(())
}
fn body<'a>(cx: &mut Cx<'a>, r: Buf<'a>, xf: u8, ep: u8, up: bool) -> R {
    if r.len() == 0 { return Ok(()); }
    if xf == 2 { if ep & 0x80 != 0 && up { if let Some(s) = descs(cx, r)? { info!(cx, "GET DESCRIPTOR Response {s}"); return Ok(()); } } seq(cx, r, 0, &[(&USB_CONTROL_RESPONSE, r.len())])?; return Ok(()); }
    if xf == 3 && ms(cx, r) { return Ok(()); } if xf == 0 { seq(cx, r, 0, &[(&USB_ISO_DATA, r.len())])?; return Ok(()); } let n = cx.bytes(&USB_CAPDATA, r, 0, r.len())?; let _ = n; let n = last(cx); if n != NOP { cx.nodes[n].depth = 0; } Ok(())
}
/// Descriptor chain of a control-IN completion. The request is in another packet, so only well-formed chains are accepted.
fn descs<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R<Option<&'static str>> {
    if b.len() < 2 { return Ok(None); } let (l, t) = (b.d[0] as usize, b.d[1]); let ok = match t { 1 => l == 18 && b.len() <= 18 && b.len() >= 8, 2 | 7 => l == 9 && b.len() >= 4, 3 => l == b.len() && l % 2 == 0 && l >= 4, 6 => l == 10 && b.len() == 10, 0x0f => l == 5 && b.len() >= 5, _ => false }; if !ok { return Ok(None); }
    let mut o = 0; while o + 2 <= b.len() { let (l, t) = (b.u8(o)? as usize, b.u8(o + 1)?); if l < 2 { break; } let nm = USB_BDESCRIPTORTYPE.lookup(t as u64).unwrap_or("UNKNOWN"); let d = b.sub(o, l); top(cx, b, o, l, &format!("{nm} DESCRIPTOR")); let r = desc(cx, d, t, l); cx.close(); if r.is_err() { break; } o += l; } Ok(USB_BDESCRIPTORTYPE.lookup(t as u64))
}
fn desc<'a>(cx: &mut Cx<'a>, b: Buf<'a>, t: u8, l: usize) -> R {
    seq(cx, b, 0, &[(&USB_BLENGTH, 1), (&USB_BDESCRIPTORTYPE, 1)])?;
    match t {
        1 => { seq_le(cx, b, 2, &[(&USB_BCDUSB, 2), (&USB_BDEVICECLASS, 1), (&USB_BDEVICESUBCLASS, 1), (&USB_BDEVICEPROTOCOL, 1), (&USB_BMAXPACKETSIZE0, 1)])?; seq_le(cx, b, 8, &[(&USB_IDVENDOR, 2), (&USB_IDPRODUCT, 2), (&USB_BCDDEVICE, 2), (&USB_IMANUFACTURER, 1), (&USB_IPRODUCT, 1), (&USB_ISERIALNUMBER, 1), (&USB_BNUMCONFIGURATIONS, 1)])?; }
        2 | 7 => { seq_le(cx, b, 2, &[(&USB_WTOTALLENGTH, 2), (&USB_BNUMINTERFACES, 1), (&USB_BCONFIGURATIONVALUE, 1), (&USB_ICONFIGURATION, 1), (&USB_CONFIGURATION_BMATTRIBUTES, 1)])?; cx.open(); cx.flags(b, 7, 1, &[(&USB_CONFIGURATION_LEGACY10BUSPOWERED, 0x80), (&USB_CONFIGURATION_SELFPOWERED, 0x40), (&USB_CONFIGURATION_REMOTEWAKEUP, 0x20)])?; cx.close(); let v = b.u8(8)?; let n = cx.add(&USB_BMAXPOWER, b, 8, 1, Value::U(v as u64)); append!(cx, n, "  ({}mA)", v as u32 * 2); }
        3 => { if l == 4 { seq_le(cx, b, 2, &[(&USB_WLANGID, 2)])?; } else { cx.utf16(&USB_BSTRING, b, 2, l - 2)?; } }
        4 => { seq(cx, b, 2, &[(&USB_BINTERFACENUMBER, 1), (&USB_BALTERNATESETTING, 1), (&USB_BNUMENDPOINTS, 1), (&USB_BINTERFACECLASS, 1), (&USB_BINTERFACESUBCLASS, 1), (&USB_BINTERFACEPROTOCOL, 1), (&USB_IINTERFACE, 1)])?; }
        5 => { let a = b.u8(3)?; seq(cx, b, 2, &[(&USB_BENDPOINTADDRESS, 1)])?; cx.open(); cx.flags(b, 2, 1, &[(&USB_BENDPOINTADDRESS_DIRECTION, 0x80), (&USB_BENDPOINTADDRESS_NUMBER, 0xf)])?; cx.close(); seq(cx, b, 3, &[(&USB_BMATTRIBUTES, 1)])?; cx.open(); cx.flags(b, 3, 1, &[(&USB_BMATTRIBUTES_TRANSFER, 0x3)])?; if a & 3 == 1 { cx.flags(b, 3, 1, &[(&USB_BMATTRIBUTES_SYNC, 0xc), (&USB_BMATTRIBUTES_BEHAVIOUR, 0x30)])?; } cx.close(); seq_le(cx, b, 4, &[(&USB_WMAXPACKETSIZE, 2)])?; cx.open(); if matches!(a & 3, 1 | 3) { cx.flags_le(b, 4, 2, &[(&USB_WMAXPACKETSIZE_SLOTS, 0x1800)])?; } cx.flags_le(b, 4, 2, &[(&USB_WMAXPACKETSIZE_SIZE, 0x7ff)])?; cx.close(); seq(cx, b, 6, &[(&USB_BINTERVAL, 1)])?; }
        6 => { seq_le(cx, b, 2, &[(&USB_BCDUSB, 2), (&USB_BDEVICECLASS, 1), (&USB_BDEVICESUBCLASS, 1), (&USB_BDEVICEPROTOCOL, 1), (&USB_BMAXPACKETSIZE0, 1), (&USB_BNUMCONFIGURATIONS, 1)])?; }
        0x0b => { seq(cx, b, 2, &[(&USB_BFIRSTINTERFACE, 1), (&USB_BINTERFACECOUNT, 1), (&USB_BFUNCTIONCLASS, 1), (&USB_BFUNCTIONSUBCLASS, 1), (&USB_BFUNCTIONPROTOCOL, 1), (&USB_IFUNCTION, 1)])?; }
        _ => {}
    }
    Ok(())
}
/// Bulk-only transport wrappers, recognised by signature and exact size.
fn ms<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> bool {
    let cbw = b.len() == 31 && b.d.starts_with(b"USBC"); if !cbw && !(b.len() == 13 && b.d.starts_with(b"USBS")) { return false; }
    let up = cx.info.clone(); cx.layer(&USBMS, b, b.len()); let _ = up; let _: R = (|| { if cbw { seq_le(cx, b, 0, &[(&USBMS_DCBWSIGNATURE, 4), (&USBMS_DCBWTAG, 4), (&USBMS_DCBWDATATRANSFERLENGTH, 4), (&USBMS_DCBWFLAGS, 1)])?; cx.flags(b, 13, 1, &[(&USBMS_DCBWTARGET, 0x70), (&USBMS_DCBWLUN, 0xf)])?; cx.flags(b, 14, 1, &[(&USBMS_DCBWCBLENGTH, 0x1f)])?; let c = b.u8(15)?; let s = match c { 0 => "Test Unit Ready", 3 => "Request Sense", 0x12 => "Inquiry", 0x1a => "Mode Sense(6)", 0x1b => "Start Stop Unit", 0x1e => "Prevent/Allow Medium Removal", 0x23 => "Read Format Capacities", 0x25 => "Read Capacity(10)", 0x28 => "Read(10)", 0x2a => "Write(10)", 0x35 => "Synchronize Cache(10)", 0x2f => "Verify(10)", 0x5a => "Mode Sense(10)", _ => "Unknown" }; info!(cx, "SCSI {s} LUN: 0x{:02x} ", b.u8(13)? & 15); if c == 0x28 || c == 0x2a { info_add!(cx, "({} blocks) at LBA: 0x{:08x} ", b.be16(22)?, b.be32(17)?); } text!(cx, b, 15, (b.u8(14)? & 31) as usize, "SCSI CDB {s}"); } else { seq_le(cx, b, 0, &[(&USBMS_DCSWSIGNATURE, 4), (&USBMS_DCBWTAG, 4), (&USBMS_DCSWDATARESIDUE, 4), (&USBMS_DCSWSTATUS, 1)])?; info!(cx, "SCSI Response ({})", if b.u8(12)? == 0 { "Good" } else { "Check Condition" }); } Ok(()) })(); true
}

static ERRS: [(u32, &str); 9] = [(1, "Transmit timeout"), (2, "Lost arbitration"), (4, "Controller problems"), (8, "Protocol violation"), (0x10, "Transceiver status"), (0x20, "No acknowledgment"), (0x40, "Bus off"), (0x80, "Bus error"), (0x100, "Controller restarted")];
pub fn can<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let sll = cx.protocol == "SLL"; let id = if sll { b.le32(0)? } else { b.be32(0)? };
    if b.u8(4)? & 0x80 != 0 {
        let (pr, vc, l) = (id & 0xffff, id >> 16 & 0xff, b.le16(6)? as usize); let ly = cx.layer(&CANXL, b, 12); let s = format!("Priority: {pr} (0x{pr:03x}), VCID: {vc} (0x{vc:02X}), Length: {l}"); append!(cx, ly, ", {s}"); info!(cx, "{s}");
        cx.add(&CANXL_PRIORITY, b, 0, 4, Value::U(pr as u64)); cx.add(&CANXL_VCID, b, 0, 4, Value::U(vc as u64)); cx.flags(b, 4, 1, &[(&CANXL_FLAGS_SEC, 0x1), (&CANXL_FLAGS_RRS, 0x2), (&CANXL_FLAGS_XL, 0x80)])?; seq(cx, b, 5, &[(&CANXL_SDU_TYPE, 1)])?; seq_le(cx, b, 6, &[(&CANXL_LEN, 2), (&CANXL_ACCEPTANCE_FIELD, 4)])?; b.bytes(12, l)?; let p = cx.protocol; cx.data(b.sub(12, l)); cx.protocol = p; if b.len() > 12 + l { seq(cx, b, 12 + l, &[(&CAN_PADDING, b.len()-12-l)])?; } return Ok(());
    }
    let (l, fl) = (b.u8(4)? as usize, b.u8(5)?); let fd = b.len() == 72 || fl & 4 != 0 || l > 8; let (x, err) = (id >> 31 != 0, id & 1 << 29 != 0 && !fd); let v = if x || err { id & 0x1fff_ffff } else { id & 0x7ff }; if l > 64 { return Err(Short); }
    let ly = cx.layer(if fd { &CANFD } else { &CAN }, b, 8); let s = format!("{}ID: {v} (0x{v:0w$x}), Length: {l}{}", if x { "Ext. " } else { "" }, if !err && id & 1 << 30 != 0 && !fd { " (Remote Transmission Request)" } else { "" }, w = if x { 8 } else { 3 }); append!(cx, ly, ", {}", s.split(" (Rem").next().unwrap_or("")); 
    if err { cx.add(&CAN_FLAGS_ERR, b, 0, 4, Value::B(true)); for (f, m) in [(&CAN_ERR_TX_TIMEOUT, 1u32), (&CAN_ERR_LOSTARB, 2), (&CAN_ERR_CTRL, 4), (&CAN_ERR_PROT, 8), (&CAN_ERR_TRX, 16), (&CAN_ERR_ACK, 32), (&CAN_ERR_BUSOFF, 64), (&CAN_ERR_BUSERROR, 128), (&CAN_ERR_RESTARTED, 256)] { cx.add(f, b, 0, 4, Value::B(id & m != 0)); } cx.add(&CAN_ERR_RESERVED, b, 0, 4, Value::U((id >> 9 & 0xfffff) as u64)); let e: Vec<&str> = ERRS.iter().filter(|e| v & e.0 != 0).map(|e| e.1).collect(); info!(cx, "ERR: {}", if e.is_empty() { "Reserved".to_string() } else { e.join(", ") }); }
    else { cx.add(&CAN_IDENT, b, 0, 4, Value::U(v as u64)); let n = last(cx); label!(cx, n, "ID: {v} (0x{v:0w$x})", w = if x { 8 } else { 3 }); for (f, m) in [(&CAN_FLAGS_XTD, 1u32 << 31), (&CAN_FLAGS_RTR, 1 << 30), (&CAN_FLAGS_ERR, 1 << 29)].into_iter().take(if fd { 1 } else { 3 }) { cx.add(f, b, 0, 4, Value::B(id & m != 0)); } info!(cx, "{s}"); }
    seq(cx, b, 4, &[(&CAN_LEN, 1)])?; if fd { cx.flags(b, 5, 1, &[(&CANFD_FLAGS_BRS, 1), (&CANFD_FLAGS_ESI, 2), (&CANFD_FLAGS_FDF, 4)])?; seq(cx, b, 6, &[(&CAN_RESERVED, 2)])?; } else { seq(cx, b, 5, &[(&CAN_RESERVED, 2), (&CAN_LEN8DLC, 1)])?; }
    if err { if v & 2 != 0 { seq(cx, b, 8, &[(&CAN_ERR_LOSTARB_BITNUM, 1)])?; } if v & 4 != 0 { cx.flags(b, 9, 1, &[(&CAN_ERR_CTRL_RX_OVERFLOW, 0x1), (&CAN_ERR_CTRL_TX_OVERFLOW, 0x2), (&CAN_ERR_CTRL_RX_WARNING, 0x4), (&CAN_ERR_CTRL_TX_WARNING, 0x8), (&CAN_ERR_CTRL_RX_PASSIVE, 0x10), (&CAN_ERR_CTRL_TX_PASSIVE, 0x20), (&CAN_ERR_CTRL_ACTIVE, 0x40)])?; } if v & 8 != 0 { cx.flags(b, 10, 1, &[(&CAN_ERR_PROT_TYPE_BIT, 0x1), (&CAN_ERR_PROT_TYPE_FORM, 0x2), (&CAN_ERR_PROT_TYPE_STUFF, 0x4), (&CAN_ERR_PROT_TYPE_BIT0, 0x8), (&CAN_ERR_PROT_TYPE_BIT1, 0x10), (&CAN_ERR_PROT_TYPE_OVERLOAD, 0x20), (&CAN_ERR_PROT_TYPE_ACTIVE, 0x40), (&CAN_ERR_PROT_TYPE_TX, 0x80)])?; seq(cx, b, 11, &[(&CAN_ERR_PROT_LOCATION, 1)])?; } if v & 16 != 0 { cx.flags(b, 12, 1, &[(&CAN_ERR_TRX_CANH, 0xf), (&CAN_ERR_TRX_CANL, 0xf0)])?; } let t = format!("{:02x} {:02x} {:02x}", b.u8(13)?, b.u8(14)?, b.u8(15)?); cx.add_str(&CAN_ERR_SPEC, b, 13, 3, &t); return Ok(()); }
    let p = cx.protocol; if l > 0 && (fd || id & 1 << 30 == 0) { b.bytes(8, l)?; cx.data(b.sub(8, l)); cx.protocol = p; } if b.len() > 8 + l { seq(cx, b, 8 + l, &[(&CAN_PADDING, b.len()-8-l)])?; } Ok(())
}
