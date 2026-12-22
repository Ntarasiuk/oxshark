//! Records in pcapng files that are not packets: custom blocks, systemd journal entries and Sysdig events.
use crate::capture::{CUSTOM, EVENT, JOURNAL};
use crate::dissect::{Bind::*, Table::*, *};
use crate::field::*;

fields! {
    PCAPNG = proto("pcapng_custom", "PCAPNG Custom Block", "PCAPNG");
    PEN = uint("frame.cb_pen", "Private Enterprise Number").vals_fn(pen);
    SYSDIG = proto("sysdig", "Sysdig Event", "Sysdig Event");
    JOURNAL_P = proto("systemd_journal", "systemd Journal Entry", "systemd Journal");
    MESSAGE = string("systemd_journal.message", "Message");
    MESSAGE_ID = string("systemd_journal.message_id", "Message ID");
    PRIORITY = uint("systemd_journal.priority", "Priority").vals(&[(0, "EMERG - system is unusable"), (1, "ALERT - action must be taken immediately"), (2, "CRIT - critical conditions"), (3, "ERR - error conditions"), (4, "WARNING - warning conditions"), (5, "NOTICE - normal but significant condition"), (6, "INFO - informational"), (7, "DEBUG - debug-level messages")]);
    FACILITY = uint("systemd_journal.syslog_facility", "Syslog facility");
    SYSLOG_ID = string("systemd_journal.syslog_id", "Syslog identifier");
    SYSLOG_PID = uint("systemd_journal.syslog_pid", "Syslog PID");
    ERRNO = uint("systemd_journal.errno", "Errno");
    CODE_FILE = string("systemd_journal.code_file", "Code file");
    CODE_LINE = uint("systemd_journal.code_line", "Code line");
    CODE_FUNC = string("systemd_journal.code_func", "Code func");
    PID = uint("systemd_journal.pid", "PID");
    UID = uint("systemd_journal.uid", "UID");
    GID = uint("systemd_journal.gid", "GID");
    COMM = string("systemd_journal.comm", "Command name");
    EXE = string("systemd_journal.exe", "Executable path");
    CMDLINE = string("systemd_journal.cmdline", "Command line");
    CAPS = string("systemd_journal.cap_effective", "Effective capability");
    CGROUP = string("systemd_journal.systemd_cgroup", "Systemd cgroup");
    SLICE = string("systemd_journal.systemd_slice", "Systemd slice");
    UNIT = string("systemd_journal.systemd_unit", "Systemd unit");
    USER_UNIT = string("systemd_journal.systemd_user_unit", "Systemd user unit");
    BOOT = string("systemd_journal.boot_id", "Boot ID");
    MACHINE = string("systemd_journal.machine_id", "Machine ID");
    INVOCATION = string("systemd_journal.systemd_invocation_id", "Systemd invocation ID");
    HOST = string("systemd_journal.hostname", "Hostname");
    TRANSPORT = string("systemd_journal.transport", "Transport");
    OTHER = string("systemd_journal.field", "Field");
}
pub static MODULE: Module = Module { fields: FIELDS, dissectors: &[
    Dissector::new(&PCAPNG, custom).on(&[On(Dlt, CUSTOM as u32)]),
    Dissector::new(&SYSDIG, sysdig).on(&[On(Dlt, EVENT as u32)]),
    Dissector::new(&JOURNAL_P, journal).on(&[On(Dlt, JOURNAL as u32)]),
] };

fn pen(v: u64) -> Option<&'static str> { Some(match v { 10949 => "Netflix.com", 32622 => "Wireshark Foundation", 46254 => "Vector Informatik GmbH", _ => return None }) }

fn custom<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&PCAPNG, b, 0);
    let (ty, pen_no) = cx.t.custom_block(cx.pkt).ok_or(Short)?;
    cx.gen_plain(&PEN, Value::U(pen_no as u64));
    info!(cx, "Custom Block: PEN = {} ({pen_no}), will{} be copied", pen(pen_no as u64).unwrap_or("Unknown"), if ty == 0xbad { "" } else { " not" });
    cx.data(b); Ok(())
}
fn sysdig<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R { cx.layer(&SYSDIG, b, 0); cx.data(b); Ok(()) }

/// Journal Export Format: `NAME=text` lines, or `NAME`, a little-endian length and raw bytes.
fn journal<'a>(cx: &mut Cx<'a>, b: Buf<'a>) -> R {
    cx.layer(&JOURNAL_P, b, b.len());
    let mut o = 0;
    while o < b.len() {
        let end = b.d[o..].iter().position(|c| *c == b'\n').map_or(b.len(), |p| o + p);
        let line = &b.d[o..end];
        let (name, at, len, next) = match line.iter().position(|c| *c == b'=') {
            Some(p) => (&line[..p], o + p + 1, line.len() - p - 1, end + 1),
            None if line.is_empty() || end + 9 > b.len() => { o = end + 1; continue; }
            None => { let n = u64::from_le_bytes(b.bytes(end + 1, 8)?.try_into().unwrap()); let n = usize::try_from(n).ok().filter(|n| *n <= b.len() - end - 9).ok_or(Short)?; (line, end + 9, n, end + 10 + n) }
        };
        let f = match name {
            b"MESSAGE" => &MESSAGE, b"MESSAGE_ID" => &MESSAGE_ID, b"PRIORITY" => &PRIORITY, b"SYSLOG_FACILITY" => &FACILITY, b"SYSLOG_IDENTIFIER" => &SYSLOG_ID, b"SYSLOG_PID" => &SYSLOG_PID, b"ERRNO" => &ERRNO,
            b"CODE_FILE" => &CODE_FILE, b"CODE_LINE" => &CODE_LINE, b"CODE_FUNC" => &CODE_FUNC, b"_PID" => &PID, b"_UID" => &UID, b"_GID" => &GID, b"_COMM" => &COMM, b"_EXE" => &EXE, b"_CMDLINE" => &CMDLINE, b"_CAP_EFFECTIVE" => &CAPS,
            b"_SYSTEMD_CGROUP" => &CGROUP, b"_SYSTEMD_SLICE" => &SLICE, b"_SYSTEMD_UNIT" => &UNIT, b"_SYSTEMD_USER_UNIT" => &USER_UNIT, b"_BOOT_ID" => &BOOT, b"_MACHINE_ID" => &MACHINE, b"_SYSTEMD_INVOCATION_ID" => &INVOCATION, b"_HOSTNAME" => &HOST, b"_TRANSPORT" => &TRANSPORT,
            _ => &OTHER,
        };
        let v = cx.arena.alloc_str(&String::from_utf8_lossy(if std::ptr::eq(f, &OTHER) { &b.d[o..(at + len).min(b.len())] } else { &b.d[at..at + len] }));
        if std::ptr::eq(f, &MESSAGE) { info!(cx, "{v}"); }
        let val = if f.ty == MESSAGE.ty { Value::S(v) } else { match v.trim().parse() { Ok(n) => Value::U(n), Err(_) => { o = next; continue; } } };
        cx.add(f, b, o, at + len - o, val);
        o = next;
    }
    Ok(())
}
