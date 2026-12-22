//! Precision Time Protocol: IEEE 1588-2002 (v1) headers and IEEE 1588-2008/2019 (v2).
use super::util::*;
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    PTP_FLAGS_LI61 = boolean("ptp.flags.li61", "PTP_LI61");
    PTP_FLAGS_LI59 = boolean("ptp.flags.li59", "PTP_LI59");
    PTP_FLAGS_BOUNDARY_CLOCK = boolean("ptp.flags.boundary_clock", "PTP_BOUNDARY_CLOCK");
    PTP_FLAGS_ASSIST = boolean("ptp.flags.assist", "PTP_ASSIST");
    PTP_FLAGS_EXT_SYNC = boolean("ptp.flags.ext_sync", "PTP_EXT_SYNC");
    PTP_FLAGS_PARENT_STATS = boolean("ptp.flags.parent_stats", "PTP_PARENT_STATS");
    PTP_FLAGS_SYNC_BURST = boolean("ptp.flags.sync_burst", "PTP_SYNC_BURST");
    PTP_V2_MAJORSDOID = hex("ptp.v2.majorsdoid", "majorSdoId", 2);
    PTP_V2_MESSAGETYPE = hex("ptp.v2.messagetype", "messageType", 2).vals(&[(0, "Sync Message"), (1, "Delay_Req Message"), (2, "Peer_Delay_Req Message"), (3, "Peer_Delay_Resp Message"), (8, "Follow_Up Message"), (9, "Delay_Resp Message"), (10, "Peer_Delay_Resp_Follow_Up Message"), (11, "Announce Message"), (12, "Signaling Message"), (13, "Management Message")]);
    PTP_V2_MINORVERSIONPTP = uint("ptp.v2.minorversionptp", "minorVersionPTP");
    PTP_V2_VERSIONPTP = uint("ptp.v2.versionptp", "versionPTP");
    PTP_V2_FLAGS_SECURITY = boolean("ptp.v2.flags.security", "PTP_SECURITY");
    PTP_V2_FLAGS_SPECIFIC2 = boolean("ptp.v2.flags.specific2", "PTP profile Specific 2");
    PTP_V2_FLAGS_SPECIFIC1 = boolean("ptp.v2.flags.specific1", "PTP profile Specific 1");
    PTP_V2_FLAGS_UNICAST = boolean("ptp.v2.flags.unicast", "PTP_UNICAST");
    PTP_V2_FLAGS_TWOSTEP = boolean("ptp.v2.flags.twostep", "PTP_TWO_STEP");
    PTP_V2_FLAGS_ALTERNATEMASTER = boolean("ptp.v2.flags.alternatemaster", "PTP_ALTERNATE_MASTER");
    PTP_V2_FLAGS_SYNCHRONIZATIONUNCERTAIN = boolean("ptp.v2.flags.synchronizationUncertain", "SYNCHRONIZATION_UNCERTAIN");
    PTP_V2_FLAGS_FREQUENCYTRACEABLE = boolean("ptp.v2.flags.frequencytraceable", "FREQUENCY_TRACEABLE");
    PTP_V2_FLAGS_TIMETRACEABLE = boolean("ptp.v2.flags.timetraceable", "TIME_TRACEABLE");
    PTP_V2_FLAGS_TIMESCALE = boolean("ptp.v2.flags.timescale", "PTP_TIMESCALE");
    PTP_V2_FLAGS_UTCREASONABLE = boolean("ptp.v2.flags.utcreasonable", "PTP_UTC_REASONABLE");
    PTP_V2_FLAGS_LI59 = boolean("ptp.v2.flags.li59", "PTP_LI_59");
    PTP_V2_FLAGS_LI61 = boolean("ptp.v2.flags.li61", "PTP_LI_61");
    PTP_V2_MM_RESERVED1 = uint("ptp.v2.mm.reserved1", "reserved");
    PTP_V2_MM_ACTION = uint("ptp.v2.mm.action", "action").vals(&[(0, "GET"), (1, "SET"), (2, "RESPONSE"), (3, "COMMAND"), (4, "ACKNOWLEDGE")]);
    PTP_V2_SIG_TLV_MESSAGETYPE = hex("ptp.v2.sig.tlv.messageType", "messageType", 2);
    PTP_V2_MM_TWOSTEP = boolean("ptp.v2.mm.twoStep", "Two step");
    PTP_V2_MM_SLAVEONLY = boolean("ptp.v2.mm.SlaveOnly", "Slave only");
    PTP_VERSIONPTP = uint("ptp.versionptp", "versionPTP");
    PTP_VERSIONNETWORK = uint("ptp.versionnetwork", "versionNetwork");
    PTP_MESSAGETYPE = uint("ptp.messagetype", "messageType").vals(&[(1, "Event Message"), (2, "General Message")]);
    PTP_SOURCECOMMUNICATIONTECHNOLOGY = uint("ptp.sourcecommunicationtechnology", "sourceCommunicationTechnology").vals(&[(0, "Closed system"), (1, "IEEE 802.3 (Ethernet)")]);
    PTP_SOURCEUUID = mac("ptp.sourceuuid", "sourceUuid");
    PTP_SOURCEPORTID = uint("ptp.sourceportid", "sourcePortId");
    PTP_SEQUENCEID = uint("ptp.sequenceid", "sequenceId");
    PTP_CONTROLFIELD = uint("ptp.controlfield", "controlField").vals(&[(0, "Sync Message"), (1, "Delay_Req Message"), (2, "Follow_Up Message"), (3, "Delay_Resp Message"), (4, "Management Message")]);
    PTP_FLAGS = hex("ptp.flags", "flags", 4);
    PTP_FU_ASSOCIATEDSEQUENCEID = uint("ptp.fu.associatedsequenceid", "associatedSequenceId");
    PTP_V2_MESSAGELENGTH = uint("ptp.v2.messagelength", "messageLength");
    PTP_V2_DOMAINNUMBER = uint("ptp.v2.domainnumber", "domainNumber");
    PTP_V2_MINORSDOID = uint("ptp.v2.minorsdoid", "minorSdoId");
    PTP_V2_FLAGS = hex("ptp.v2.flags", "flags", 4);
    PTP_V2_MESSAGETYPESPECIFIC = uint("ptp.v2.messagetypespecific", "messageTypeSpecific");
    PTP_V2_CLOCKIDENTITY = hex("ptp.v2.clockidentity", "ClockIdentity", 16);
    PTP_V2_SOURCEPORTID = uint("ptp.v2.sourceportid", "SourcePortID");
    PTP_V2_SEQUENCEID = uint("ptp.v2.sequenceid", "sequenceId");
    PTP_V2_CONTROLFIELD = uint("ptp.v2.controlfield", "controlField").vals(&[(0, "Sync Message"), (1, "Delay_Req Message"), (2, "Follow_Up Message"), (3, "Delay_Resp Message"), (4, "Management Message"), (5, "Other Message")]);
    PTP_V2_PDRQ_RESERVED = bytes("ptp.v2.pdrq.reserved", "reserved");
    PTP_V2_PDRS_REQUESTINGPORTIDENTITY = hex("ptp.v2.pdrs.requestingportidentity", "requestingSourcePortIdentity", 16);
    PTP_V2_PDRS_REQUESTINGSOURCEPORTID = uint("ptp.v2.pdrs.requestingsourceportid", "requestingSourcePortId");
    PTP_V2_DR_REQUESTINGSOURCEPORTIDENTITY = hex("ptp.v2.dr.requestingsourceportidentity", "requestingSourcePortIdentity", 16);
    PTP_V2_DR_REQUESTINGSOURCEPORTID = uint("ptp.v2.dr.requestingsourceportid", "requestingSourcePortId");
    PTP_V2_PDFU_REQUESTINGPORTIDENTITY = hex("ptp.v2.pdfu.requestingportidentity", "requestingSourcePortIdentity", 16);
    PTP_V2_PDFU_REQUESTINGSOURCEPORTID = uint("ptp.v2.pdfu.requestingsourceportid", "requestingSourcePortId");
    PTP_V2_AN_ORIGINCURRENTUTCOFFSET = int("ptp.v2.an.origincurrentutcoffset", "originCurrentUTCOffset");
    PTP_V2_AN_RESERVED2 = bytes("ptp.v2.an.reserved2", "reserved");
    PTP_V2_AN_PRIORITY1 = uint("ptp.v2.an.priority1", "priority1");
    PTP_V2_AN_GRANDMASTERCLOCKCLASS = uint("ptp.v2.an.grandmasterclockclass", "grandmasterClockClass");
    PTP_V2_AN_GRANDMASTERCLOCKACCURACY = hex("ptp.v2.an.grandmasterclockaccuracy", "grandmasterClockAccuracy", 2).vals(&[(0x20, "The time is accurate to within 25 ns"), (0x21, "The time is accurate to within 100 ns"), (0x22, "The time is accurate to within 250 ns"), (0x23, "The time is accurate to within 1 us"), (0x24, "The time is accurate to within 2,5 us"), (0x25, "The time is accurate to within 10 us"), (0x26, "The time is accurate to within 25 us"), (0x27, "The time is accurate to within 100 us"), (0x28, "The time is accurate to within 250 us"), (0x29, "The time is accurate to within 1 ms"), (0x2a, "The time is accurate to within 2,5 ms"), (0x2b, "The time is accurate to within 10 ms"), (0x2c, "The time is accurate to within 25 ms"), (0x2d, "The time is accurate to within 100 ms"), (0x2e, "The time is accurate to within 250 ms"), (0x2f, "The time is accurate to within 1 s"), (0x30, "The time is accurate to within 10 s"), (0x31, "The time is accurate to >10 s"), (0xfe, "Accuracy Unknown")]);
    PTP_V2_AN_GRANDMASTERCLOCKVARIANCE = uint("ptp.v2.an.grandmasterclockvariance", "grandmasterClockVariance");
    PTP_V2_AN_PRIORITY2 = uint("ptp.v2.an.priority2", "priority2");
    PTP_V2_AN_GRANDMASTERCLOCKIDENTITY = hex("ptp.v2.an.grandmasterclockidentity", "grandmasterClockIdentity", 16);
    PTP_V2_AN_LOCALSTEPSREMOVED = uint("ptp.v2.an.localstepsremoved", "localStepsRemoved");
    PTP_V2_TIMESOURCE = hex("ptp.v2.timesource", "TimeSource", 2).vals(&[(0x10, "ATOMIC_CLOCK"), (0x20, "GPS"), (0x30, "TERRESTRIAL_RADIO"), (0x40, "PTP"), (0x50, "NTP"), (0x60, "HAND_SET"), (0x90, "OTHER"), (0xa0, "INTERNAL_OSCILLATOR")]);
    PTP_V2_SIG_TARGETPORTIDENTITY = hex("ptp.v2.sig.targetportidentity", "targetPortIdentity", 16);
    PTP_V2_SIG_TARGETPORTID = uint("ptp.v2.sig.targetportid", "targetPortId");
    PTP_V2_MM_TARGETPORTIDENTITY = hex("ptp.v2.mm.targetportidentity", "targetPortIdentity", 16);
    PTP_V2_MM_TARGETPORTID = uint("ptp.v2.mm.targetportid", "targetPortId");
    PTP_V2_MM_STARTINGBOUNDARYHOPS = uint("ptp.v2.mm.startingboundaryhops", "startingBoundaryHops");
    PTP_V2_MM_BOUNDARYHOPS = uint("ptp.v2.mm.boundaryhops", "boundaryHops");
    PTP_V2_MM_RESERVED2 = bytes("ptp.v2.mm.reserved2", "reserved");
    PTP_V2_TLV_TLVTYPE = hex("ptp.v2.tlv.tlvType", "tlvType", 4).vals(&[(1, "Management"), (2, "Management error status"), (3, "Organization extension"), (4, "Request unicast transmission"), (5, "Grant unicast transmission"), (6, "Cancel unicast transmission"), (7, "Acknowledge cancel unicast transmission"), (8, "Path trace"), (9, "Alternate time offset indicator")]);
    PTP_V2_TLV_LENGTHFIELD = uint("ptp.v2.tlv.lengthField", "lengthField");
    PTP_V2_MM_MANAGEMENTID = uint("ptp.v2.mm.managementId", "managementId").vals(&[(0, "Null management"), (1, "Clock description"), (2, "User description"), (3, "Save in non volatile storage"), (4, "Reset non volatile storage"), (5, "Initialize"), (6, "Fault log"), (7, "Fault log reset"), (0x2000, "Default dataset"), (0x2001, "Current dataset"), (0x2002, "Parent dataset"), (0x2003, "Time properties dataset"), (0x2004, "Port dataset"), (0x2005, "Priority 1"), (0x2006, "Priority 2"), (0x2007, "Domain"), (0x2008, "Slave only"), (0x2009, "Log mean announce interval"), (0x200a, "Announce receipt timeout"), (0x200b, "Log mean sync interval"), (0x200c, "Version number"), (0x200d, "Enable port"), (0x200e, "Disable port"), (0x200f, "Time"), (0x2010, "Clock accuracy"), (0x2011, "UTC properties"), (0x2012, "Traceability properties"), (0x2013, "Timescale properties"), (0x2014, "Unicast negotiation enable"), (0x2015, "Path trace list"), (0x2016, "Path trace enable"), (0x2017, "Grandmaster cluster table"), (0x2018, "Unicast master table"), (0x2019, "Unicast master max table size"), (0x201a, "Acceptable master table"), (0x201b, "Acceptable master table enabled"), (0x201c, "Acceptable master max table size"), (0x201d, "Alternate master"), (0x201e, "Alternate time offset enable"), (0x201f, "Alternate time offset name"), (0x2020, "Alternate time offset max key"), (0x2021, "Alternate time offset properties"), (0x4000, "Transparent clock default dataset"), (0x4001, "Transparent clock port dataset"), (0x4002, "Primary domain"), (0x6000, "Delay mechanism"), (0x6001, "Log min mean Pdelay_Req interval")]);
    PTP_V2_AN_PATHSEQUENCE = hex("ptp.v2.an.pathsequence", "PathSequence", 16);
    PTP_V2_TLV_OE_ORGANIZATIONID = uint("ptp.v2.tlv.oe.organizationId", "organizationId");
    PTP_V2_TLV_OE_ORGANIZATIONSUBTYPE = hex("ptp.v2.tlv.oe.organizationSubType", "organizationSubType", 6);
    PTP_V2_SIG_TLV_LOGINTERMESSAGEPERIOD = int("ptp.v2.sig.tlv.logInterMessagePeriod", "logInterMessagePeriod");
    PTP_V2_SIG_TLV_DURATIONFIELD = uint("ptp.v2.sig.tlv.durationField", "durationField");
    PTP_V2_MM_INITIALIZATIONKEY = uint("ptp.v2.mm.initializationKey", "initialization key");
    PTP_V2_MM_RESERVED = bytes("ptp.v2.mm.reserved", "reserved");
    PTP_V2_MM_NUMBERPORTS = uint("ptp.v2.mm.numberPorts", "number of ports");
    PTP_V2_MM_PRIORITY1 = uint("ptp.v2.mm.priority1", "priority1");
    PTP_V2_MM_CLOCKCLASS = uint("ptp.v2.mm.clockclass", "Clock class");
    PTP_V2_MM_CLOCKACCURACY = hex("ptp.v2.mm.clockaccuracy", "Clock accuracy", 2);
    PTP_V2_MM_CLOCKVARIANCE = uint("ptp.v2.mm.clockvariance", "Clock variance");
    PTP_V2_MM_PRIORITY2 = uint("ptp.v2.mm.priority2", "priority2");
    PTP_V2_MM_CLOCKIDENTITY = hex("ptp.v2.mm.clockidentity", "Clock identity", 16);
    PTP_V2_MM_DOMAINNUMBER = uint("ptp.v2.mm.domainNumber", "domain number");
    PTP = proto("ptp", "Precision Time Protocol (IEEE1588)", "PTP");
    PTP_SUBDOMAIN = string("ptp.subdomain", "subdomain");
    PTP_SDR_ORIGINTIMESTAMP = duration("ptp.sdr.origintimestamp", "originTimestamp");
    PTP_SDR_ORIGINTIMESTAMP_SECONDS = uint("ptp.sdr.origintimestamp_seconds", "originTimestamp (seconds)");
    PTP_SDR_ORIGINTIMESTAMP_NANOSECONDS = int("ptp.sdr.origintimestamp_nanoseconds", "originTimestamp (nanoseconds)");
    PTP_FU_PRECISEORIGINTIMESTAMP = duration("ptp.fu.preciseorigintimestamp", "preciseOriginTimestamp");
    PTP_FU_PRECISEORIGINTIMESTAMP_SECONDS = uint("ptp.fu.preciseorigintimestamp_seconds", "preciseOriginTimestamp (seconds)");
    PTP_FU_PRECISEORIGINTIMESTAMP_NANOSECONDS = int("ptp.fu.preciseorigintimestamp_nanoseconds", "preciseOriginTimestamp (nanoseconds)");
    PTP_DR_DELAYRECEIPTTIMESTAMP = duration("ptp.dr.delayreceipttimestamp", "delayReceiptTimestamp");
    PTP_DR_DELAYRECEIPTTIMESTAMP_SECONDS = uint("ptp.dr.delayreceipttimestamp_seconds", "delayReceiptTimestamp (Seconds)");
    PTP_DR_DELAYRECEIPTTIMESTAMP_NANOSECONDS = int("ptp.dr.delayreceipttimestamp_nanoseconds", "delayReceiptTimestamp (nanoseconds)");
    PTP_V2_CORRECTION_NS = int("ptp.v2.correction.ns", "correctionNs");
    PTP_V2_CORRECTION_SUBNS = float("ptp.v2.correction.subns", "correctionSubNs");
    PTP_V2_LOGMESSAGEINTERVAL = int("ptp.v2.logmessageinterval", "logMessageInterval");
    PTP_V2_SDR_ORIGINTIMESTAMP_SECONDS = uint("ptp.v2.sdr.origintimestamp.seconds", "originTimestamp (seconds)");
    PTP_V2_SDR_ORIGINTIMESTAMP_NANOSECONDS = int("ptp.v2.sdr.origintimestamp.nanoseconds", "originTimestamp (nanoseconds)");
    PTP_V2_PDRQ_ORIGINTIMESTAMP_SECONDS = uint("ptp.v2.pdrq.origintimestamp.seconds", "originTimestamp (seconds)");
    PTP_V2_PDRQ_ORIGINTIMESTAMP_NANOSECONDS = int("ptp.v2.pdrq.origintimestamp.nanoseconds", "originTimestamp (nanoseconds)");
    PTP_V2_PDRS_REQUESTRECEIPTTIMESTAMP_SECONDS = uint("ptp.v2.pdrs.requestreceipttimestamp.seconds", "requestreceiptTimestamp (seconds)");
    PTP_V2_PDRS_REQUESTRECEIPTTIMESTAMP_NANOSECONDS = int("ptp.v2.pdrs.requestreceipttimestamp.nanoseconds", "requestreceiptTimestamp (nanoseconds)");
    PTP_V2_FU_PRECISEORIGINTIMESTAMP_SECONDS = uint("ptp.v2.fu.preciseorigintimestamp.seconds", "preciseOriginTimestamp (seconds)");
    PTP_V2_FU_PRECISEORIGINTIMESTAMP_NANOSECONDS = uint("ptp.v2.fu.preciseorigintimestamp.nanoseconds", "preciseOriginTimestamp (nanoseconds)");
    PTP_V2_DR_RECEIVETIMESTAMP_SECONDS = uint("ptp.v2.dr.receivetimestamp.seconds", "receiveTimestamp (seconds)");
    PTP_V2_DR_RECEIVETIMESTAMP_NANOSECONDS = int("ptp.v2.dr.receivetimestamp.nanoseconds", "receiveTimestamp (nanoseconds)");
    PTP_V2_PDFU_RESPONSEORIGINTIMESTAMP_SECONDS = uint("ptp.v2.pdfu.responseorigintimestamp.seconds", "responseOriginTimestamp (seconds)");
    PTP_V2_PDFU_RESPONSEORIGINTIMESTAMP_NANOSECONDS = int("ptp.v2.pdfu.responseorigintimestamp.nanoseconds", "responseOriginTimestamp (nanoseconds)");
    PTP_V2_AN_ORIGINTIMESTAMP_SECONDS = uint("ptp.v2.an.origintimestamp.seconds", "originTimestamp (seconds)");
    PTP_V2_AN_ORIGINTIMESTAMP_NANOSECONDS = int("ptp.v2.an.origintimestamp.nanoseconds", "originTimestamp (nanoseconds)");
}


pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[Dissector::new(&PTP, ptp).on(&[On(Eth, 0x88f7), On(Udp, 319), On(Udp, 320)])] };

fn ptp<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { if b.u8(1)? & 15 == 2 { v2(cx, b) } else if b.be16(0)? == 1 { v1(cx, b) } else { cx.layer(&PTP, b, b.len()); Ok(()) } }
fn v1<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&PTP, b, b.len()); cx.protocol = "PTPv1"; let c = b.u8(32)?;
    info!(cx, "{}", match c { 0 => "Sync Message", 1 => "Delay_Request Message", 2 => "Follow_Up Message", 3 => "Delay_Response Message", 4 => "Management Message", _ => "Unknown Message" });
    seq(cx, b, 0, &[(&PTP_VERSIONPTP, 2), (&PTP_VERSIONNETWORK, 2)])?; cx.str(&PTP_SUBDOMAIN, b, 4, 16)?; seq(cx, b, 20, &[(&PTP_MESSAGETYPE, 1), (&PTP_SOURCECOMMUNICATIONTECHNOLOGY, 1), (&PTP_SOURCEUUID, 6), (&PTP_SOURCEPORTID, 2), (&PTP_SEQUENCEID, 2), (&PTP_CONTROLFIELD, 1)])?;
    seq(cx, b, 34, &[(&PTP_FLAGS, 2)])?; cx.open(); cx.flags(b, 34, 2, &[(&PTP_FLAGS_LI61, 0x1), (&PTP_FLAGS_LI59, 0x2), (&PTP_FLAGS_BOUNDARY_CLOCK, 0x4), (&PTP_FLAGS_ASSIST, 0x8), (&PTP_FLAGS_EXT_SYNC, 0x10), (&PTP_FLAGS_PARENT_STATS, 0x20), (&PTP_FLAGS_SYNC_BURST, 0x40)])?; cx.close();
    let mut ts = |f: &'static Field, s: &'static Field, n: &'static Field, o: usize| -> R { let (x, y) = (b.be32(o)?, b.be32(o + 4)? as i32); cx.add(f, b, o, 8, Value::D(x as i64 * 1_000_000_000 + y as i64)); cx.open(); cx.be(s, b, o, 4)?; cx.be_i(n, b, o + 4, 4)?; cx.close(); Ok(()) };
    match c { 0 | 1 => ts(&PTP_SDR_ORIGINTIMESTAMP, &PTP_SDR_ORIGINTIMESTAMP_SECONDS, &PTP_SDR_ORIGINTIMESTAMP_NANOSECONDS, 40)?, 2 => { ts(&PTP_FU_PRECISEORIGINTIMESTAMP, &PTP_FU_PRECISEORIGINTIMESTAMP_SECONDS, &PTP_FU_PRECISEORIGINTIMESTAMP_NANOSECONDS, 44)?; seq(cx, b, 42, &[(&PTP_FU_ASSOCIATEDSEQUENCEID, 2)])?; } 3 => ts(&PTP_DR_DELAYRECEIPTTIMESTAMP, &PTP_DR_DELAYRECEIPTTIMESTAMP_SECONDS, &PTP_DR_DELAYRECEIPTTIMESTAMP_NANOSECONDS, 40)?, _ => {} }
    Ok(())
}
fn stamp<'a>(cx: &mut Cx<'a>, b: Buf<'a>, s: &'static Field, n: &'static Field, o: usize) -> R { cx.be(s, b, o, 6)?; cx.num(n, b, o + 6, 4, false)?; Ok(()) }
fn v2<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    let (t, l) = (b.u8(0)? & 15, b.be16(2)? as usize); let b = b.sub(0, l); cx.layer(&PTP, b, l); cx.protocol = "PTPv2";
    match PTP_V2_MESSAGETYPE.lookup(t as u64) { Some(s) => info!(cx, "{s}"), None => info!(cx, "Unknown PTP Message ({t})") }
    cx.flags(b, 0, 1, &[(&PTP_V2_MAJORSDOID, 0xf0), (&PTP_V2_MESSAGETYPE, 0xf)])?; cx.flags(b, 1, 1, &[(&PTP_V2_MINORVERSIONPTP, 0xf0), (&PTP_V2_VERSIONPTP, 0xf)])?; seq(cx, b, 2, &[(&PTP_V2_MESSAGELENGTH, 2), (&PTP_V2_DOMAINNUMBER, 1), (&PTP_V2_MINORSDOID, 1), (&PTP_V2_FLAGS, 2)])?; cx.open();
    cx.flags(b, 6, 2, &[(&PTP_V2_FLAGS_SECURITY, 0x8000), (&PTP_V2_FLAGS_SPECIFIC2, 0x4000), (&PTP_V2_FLAGS_SPECIFIC1, 0x2000), (&PTP_V2_FLAGS_UNICAST, 0x400), (&PTP_V2_FLAGS_TWOSTEP, 0x200), (&PTP_V2_FLAGS_ALTERNATEMASTER, 0x100), (&PTP_V2_FLAGS_SYNCHRONIZATIONUNCERTAIN, 0x40), (&PTP_V2_FLAGS_FREQUENCYTRACEABLE, 0x20), (&PTP_V2_FLAGS_TIMETRACEABLE, 0x10), (&PTP_V2_FLAGS_TIMESCALE, 0x8), (&PTP_V2_FLAGS_UTCREASONABLE, 0x4), (&PTP_V2_FLAGS_LI59, 0x2), (&PTP_V2_FLAGS_LI61, 0x1)])?; cx.close();
    let c = b.be64(8)? as i64; text!(cx, b, 8, 8, "correctionField: {:.6} nanoseconds", c as f64 / 65536.0); cx.open(); cx.add(&PTP_V2_CORRECTION_NS, b, 8, 6, Value::I(c >> 16)); cx.add(&PTP_V2_CORRECTION_SUBNS, b, 14, 2, Value::F((c & 0xffff) as f64 / 65536.0)); cx.close();
    seq(cx, b, 16, &[(&PTP_V2_MESSAGETYPESPECIFIC, 4), (&PTP_V2_CLOCKIDENTITY, 8), (&PTP_V2_SOURCEPORTID, 2), (&PTP_V2_SEQUENCEID, 2), (&PTP_V2_CONTROLFIELD, 1)])?; let i = b.u8(33)? as i8; cx.add(&PTP_V2_LOGMESSAGEINTERVAL, b, 33, 1, Value::I(i as i64)); if i != 127 { let n = last(cx); append!(cx, n, " ({:.6} s)", 2f64.powi(i as i32)); }
    let mut o = match t {
        0 | 1 => { stamp(cx, b, &PTP_V2_SDR_ORIGINTIMESTAMP_SECONDS, &PTP_V2_SDR_ORIGINTIMESTAMP_NANOSECONDS, 34)?; 44 }
        2 => { stamp(cx, b, &PTP_V2_PDRQ_ORIGINTIMESTAMP_SECONDS, &PTP_V2_PDRQ_ORIGINTIMESTAMP_NANOSECONDS, 34)?; seq(cx, b, 44, &[(&PTP_V2_PDRQ_RESERVED, 10)])? }
        3 => { stamp(cx, b, &PTP_V2_PDRS_REQUESTRECEIPTTIMESTAMP_SECONDS, &PTP_V2_PDRS_REQUESTRECEIPTTIMESTAMP_NANOSECONDS, 34)?; seq(cx, b, 44, &[(&PTP_V2_PDRS_REQUESTINGPORTIDENTITY, 8), (&PTP_V2_PDRS_REQUESTINGSOURCEPORTID, 2)])? }
        8 => { stamp(cx, b, &PTP_V2_FU_PRECISEORIGINTIMESTAMP_SECONDS, &PTP_V2_FU_PRECISEORIGINTIMESTAMP_NANOSECONDS, 34)?; 44 }
        9 => { stamp(cx, b, &PTP_V2_DR_RECEIVETIMESTAMP_SECONDS, &PTP_V2_DR_RECEIVETIMESTAMP_NANOSECONDS, 34)?; seq(cx, b, 44, &[(&PTP_V2_DR_REQUESTINGSOURCEPORTIDENTITY, 8), (&PTP_V2_DR_REQUESTINGSOURCEPORTID, 2)])? }
        10 => { stamp(cx, b, &PTP_V2_PDFU_RESPONSEORIGINTIMESTAMP_SECONDS, &PTP_V2_PDFU_RESPONSEORIGINTIMESTAMP_NANOSECONDS, 34)?; seq(cx, b, 44, &[(&PTP_V2_PDFU_REQUESTINGPORTIDENTITY, 8), (&PTP_V2_PDFU_REQUESTINGSOURCEPORTID, 2)])? }
        11 => { stamp(cx, b, &PTP_V2_AN_ORIGINTIMESTAMP_SECONDS, &PTP_V2_AN_ORIGINTIMESTAMP_NANOSECONDS, 34)?; seq(cx, b, 44, &[(&PTP_V2_AN_ORIGINCURRENTUTCOFFSET, 2), (&PTP_V2_AN_RESERVED2, 1), (&PTP_V2_AN_PRIORITY1, 1), (&PTP_V2_AN_GRANDMASTERCLOCKCLASS, 1), (&PTP_V2_AN_GRANDMASTERCLOCKACCURACY, 1), (&PTP_V2_AN_GRANDMASTERCLOCKVARIANCE, 2), (&PTP_V2_AN_PRIORITY2, 1), (&PTP_V2_AN_GRANDMASTERCLOCKIDENTITY, 8), (&PTP_V2_AN_LOCALSTEPSREMOVED, 2), (&PTP_V2_TIMESOURCE, 1)])? }
        12 => seq(cx, b, 34, &[(&PTP_V2_SIG_TARGETPORTIDENTITY, 8), (&PTP_V2_SIG_TARGETPORTID, 2)])?,
        13 => {
            seq(cx, b, 34, &[(&PTP_V2_MM_TARGETPORTIDENTITY, 8), (&PTP_V2_MM_TARGETPORTID, 2), (&PTP_V2_MM_STARTINGBOUNDARYHOPS, 1), (&PTP_V2_MM_BOUNDARYHOPS, 1)])?; cx.flags(b, 46, 1, &[(&PTP_V2_MM_RESERVED1, 0xf0), (&PTP_V2_MM_ACTION, 0xf)])?; seq(cx, b, 47, &[(&PTP_V2_MM_RESERVED2, 1)])?;
            let a = b.u8(46)? as u64 & 15; let ty = b.be16(48)?; text!(cx, b, 48, 4 + b.be16(50)? as usize, "{} TLV", name(&PTP_V2_TLV_TLVTYPE, ty as u64)); cx.open(); seq(cx, b, 48, &[(&PTP_V2_TLV_TLVTYPE, 2), (&PTP_V2_TLV_LENGTHFIELD, 2)])?;
            if ty == 1 { let m = b.be16(52)?; seq(cx, b, 52, &[(&PTP_V2_MM_MANAGEMENTID, 2)])?; info!(cx, "Management ({}) {}", PTP_V2_MM_MANAGEMENTID.lookup(m as u64).unwrap_or("Unknown"), PTP_V2_MM_ACTION.lookup(a).unwrap_or("Unknown Action")); mgmt(cx, b, m)?; } cx.close(); return Ok(());
        }
        _ => 34,
    };
    if !matches!(t, 8 | 11 | 12) { return Ok(()); }
    while o + 4 <= l {
        let (y, k) = (b.be16(o)?, b.be16(o + 2)? as usize); text!(cx, b, o, 4 + k, "{} TLV", PTP_V2_TLV_TLVTYPE.lookup(y as u64).unwrap_or("Unknown")); cx.open(); seq(cx, b, o, &[(&PTP_V2_TLV_TLVTYPE, 2), (&PTP_V2_TLV_LENGTHFIELD, 2)])?; let v = o + 4; b.bytes(v, k)?;
        match y {
            8 => for p in (0..k / 8 * 8).step_by(8) { seq(cx, b, v + p, &[(&PTP_V2_AN_PATHSEQUENCE, 8)])?; },
            3 if k >= 6 => { seq(cx, b, v, &[(&PTP_V2_TLV_OE_ORGANIZATIONID, 3), (&PTP_V2_TLV_OE_ORGANIZATIONSUBTYPE, 3)])?; }
            4..=7 if t == 12 && k >= 1 => { cx.flags(b, v, 1, &[(&PTP_V2_SIG_TLV_MESSAGETYPE, 0xf0)])?; if (y == 4 || y == 5) && k >= 6 { seq(cx, b, v + 1, &[(&PTP_V2_SIG_TLV_LOGINTERMESSAGEPERIOD, 1), (&PTP_V2_SIG_TLV_DURATIONFIELD, 4)])?; } }
            _ => {}
        }
        cx.close(); o = v + k;
    }
    Ok(())
}
fn mgmt<'a>(cx: &mut Cx<'a>, b: Buf<'a>, m: u16) -> R {
    if b.len() <= 54 { return Ok(()); }
    match m {
        5 => { seq(cx, b, 54, &[(&PTP_V2_MM_INITIALIZATIONKEY, 2)])?; }
        0x2000 => { cx.flags(b, 54, 1, &[(&PTP_V2_MM_TWOSTEP, 0x1), (&PTP_V2_MM_SLAVEONLY, 0x2)])?; seq(cx, b, 55, &[(&PTP_V2_MM_RESERVED, 1), (&PTP_V2_MM_NUMBERPORTS, 2), (&PTP_V2_MM_PRIORITY1, 1), (&PTP_V2_MM_CLOCKCLASS, 1), (&PTP_V2_MM_CLOCKACCURACY, 1), (&PTP_V2_MM_CLOCKVARIANCE, 2), (&PTP_V2_MM_PRIORITY2, 1), (&PTP_V2_MM_CLOCKIDENTITY, 8), (&PTP_V2_MM_DOMAINNUMBER, 1), (&PTP_V2_MM_RESERVED, 1)])?; }
        0x2005 => { seq(cx, b, 54, &[(&PTP_V2_MM_PRIORITY1, 1), (&PTP_V2_MM_RESERVED, 1)])?; } 0x2006 => { seq(cx, b, 54, &[(&PTP_V2_MM_PRIORITY2, 1), (&PTP_V2_MM_RESERVED, 1)])?; } 0x2007 => { seq(cx, b, 54, &[(&PTP_V2_MM_DOMAINNUMBER, 1), (&PTP_V2_MM_RESERVED, 1)])?; }
        _ => {}
    }
    Ok(())
}
