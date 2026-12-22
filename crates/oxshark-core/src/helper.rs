//! Keeps Wireshark's tools from outliving oxshark or eating the machine.
//!
//! Some malformed captures send `sharkd` and `editcap` into an endless loop that allocates until
//! memory runs out. Every helper therefore gets a memory ceiling, dies with this process even
//! when that is killed outright, and has a deadline for each request.
use anyhow::{bail, Result};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn env(name: &str) -> Option<u64> { std::env::var(name).ok()?.parse().ok() }

/// Memory ceiling in KiB: `OXSHARK_HELPER_MB`, or a quarter of the machine's memory within 1 to 8 GiB.
fn ceiling() -> u64 {
    static C: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *C.get_or_init(|| env("OXSHARK_HELPER_MB").map_or_else(|| (total_kb() / 4).clamp(1 << 20, 8 << 20), |m| m.saturating_mul(1024)))
}
#[cfg(target_os = "linux")]
fn total_kb() -> u64 { std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| s.split_whitespace().nth(1)?.parse().ok()).unwrap_or(8 << 20) }
#[cfg(target_os = "macos")]
fn total_kb() -> u64 { Command::new("/usr/sbin/sysctl").args(["-n", "hw.memsize"]).output().ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok()).map_or(8 << 20, |b| b >> 10) }
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn total_kb() -> u64 { 8 << 20 }

/// Memory a process holds, counting what was compressed or swapped out: a runaway `sharkd` can
/// show 90 MB resident while holding 9 GB.
#[cfg(target_os = "macos")]
fn footprint_kb(pid: u32) -> u64 {
    // SAFETY: the struct is plain data of the flavour asked for.
    unsafe {
        let mut r: libc::rusage_info_v2 = std::mem::zeroed();
        if libc::proc_pid_rusage(pid as i32, libc::RUSAGE_INFO_V2, std::ptr::from_mut(&mut r).cast()) == 0 { r.ri_phys_footprint >> 10 } else { 0 }
    }
}
#[cfg(all(unix, not(target_os = "macos")))]
fn footprint_kb(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status")).map_or(0, |s| s.lines().filter(|l| l.starts_with("VmRSS:") || l.starts_with("VmSwap:")).filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()).sum())
}

/// How long one request about `file` may take: `OXSHARK_HELPER_SECS`, or a minute plus a second per 2 MB.
pub fn patience(file: Option<&std::path::Path>) -> Duration {
    Duration::from_secs(env("OXSHARK_HELPER_SECS").unwrap_or_else(|| 60 + file.and_then(|f| f.metadata().ok()).map_or(0, |m| m.len() >> 21)))
}

/// A helper process that is killed on drop, when it outgrows its ceiling, or when oxshark goes away.
pub struct Helper {
    pub child: Child,
    #[cfg(unix)] watch: Child,
    /// Cleared, under the lock, before the child is reaped and its number can be reused.
    #[cfg(unix)] alive: std::sync::Arc<std::sync::Mutex<bool>>,
    #[cfg(windows)] job: Job,
}
impl Helper {
    pub fn spawn(cmd: &mut Command) -> Result<Helper> { Helper::within(cmd, ceiling()) }
    fn within(cmd: &mut Command, max: u64) -> Result<Helper> {
        #[allow(unused_mut)]
        let mut child = cmd.spawn()?;
        #[cfg(unix)]
        {
            // A separate process, because nothing in this one runs after SIGKILL. It ignores the
            // terminal's signals so that Ctrl-C cannot take it down ahead of its charge.
            const WATCH: &str = "trap '' INT TERM HUP QUIT; while kill -0 $2 2>/dev/null; do kill -0 $1 2>/dev/null || break; sleep 0.3; done; kill -9 $2 2>/dev/null";
            let pid = child.id();
            let watch = Command::new("/bin/sh").args(["-c", WATCH, "oxshark-watch"]).args([std::process::id(), pid].map(|n| n.to_string()))
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
            let watch = match watch { Ok(w) => w, Err(e) => { let _ = child.kill(); let _ = child.wait(); return Err(e.into()); } };
            let alive = std::sync::Arc::new(std::sync::Mutex::new(true));
            let a = alive.clone();
            std::thread::spawn(move || loop {
                {
                    let on = a.lock().unwrap();
                    if !*on { break; }
                    // SAFETY: the child has not been reaped, so the number is still its own.
                    if footprint_kb(pid) > max { unsafe { libc::kill(pid as i32, libc::SIGKILL); } break; }
                }
                std::thread::sleep(Duration::from_millis(100));
            });
            Ok(Helper { child, watch, alive })
        }
        #[cfg(windows)]
        match Job::holding(&child, max << 10) { Ok(job) => Ok(Helper { child, job }), Err(e) => { let _ = child.kill(); let _ = child.wait(); Err(e.into()) } }
    }
    pub fn stop(&mut self) {
        // The watcher goes first: once the child is reaped its number may belong to someone else.
        #[cfg(unix)] { *self.alive.lock().unwrap() = false; let _ = self.watch.kill(); let _ = self.watch.wait(); }
        #[cfg(windows)] self.job.end();
        let _ = self.child.kill(); let _ = self.child.wait();
    }
}
impl Drop for Helper { fn drop(&mut self) { self.stop(); } }

/// Runs a tool to completion and returns its standard output, or its complaint as the error.
pub fn output(cmd: &mut Command, limit: Duration) -> Result<Vec<u8>> {
    let mut h = Helper::spawn(cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()))?;
    fn drain(r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> { std::thread::spawn(move || { let mut v = vec![]; let _ = r.take(ceiling() << 10).read_to_end(&mut v); v }) }
    let (out, err) = (drain(h.child.stdout.take().unwrap()), drain(h.child.stderr.take().unwrap()));
    // A tool stuck in a loop may also write forever; `drain` stops reading and it dies of a broken pipe.
    let end = Instant::now() + limit;
    let status = loop {
        // Reaping frees the process number, so the memory watch must not be looking at it then.
        #[cfg(unix)] let mut on = h.alive.lock().unwrap();
        if let Some(s) = h.child.try_wait()? { #[cfg(unix)] { *on = false; } break s; }
        #[cfg(unix)] drop(on);
        if Instant::now() > end { bail!("{} took too long", cmd.get_program().to_string_lossy()); }
        std::thread::sleep(Duration::from_millis(5));
    };
    let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
    if !status.success() { let e = String::from_utf8_lossy(&err); bail!("{}", if e.trim().is_empty() { "the tool crashed or outgrew its memory limit" } else { e.trim() }); }
    Ok(out)
}

/// A job object: Windows ends its processes when the last handle closes, however oxshark ends.
#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
// SAFETY: a job handle may be used from any thread.
unsafe impl Send for Job {}
#[cfg(windows)]
impl Job {
    fn holding(child: &Child, bytes: u64) -> std::io::Result<Job> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        // SAFETY: plain calls on a handle we just created, with a struct of the size we pass.
        unsafe {
            let j = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if j.is_null() { return Err(std::io::Error::last_os_error()); }
            let job = Job(j);
            let mut l: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            l.ProcessMemoryLimit = bytes as usize;
            if SetInformationJobObject(j, JobObjectExtendedLimitInformation, std::ptr::from_ref(&l).cast(), size_of_val(&l) as u32) == 0 || AssignProcessToJobObject(j, child.as_raw_handle()) == 0 { return Err(std::io::Error::last_os_error()); }
            Ok(job)
        }
    }
    fn end(&self) { unsafe { windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0, 1); } }
}
#[cfg(windows)]
impl Drop for Job { fn drop(&mut self) { unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0); } } }

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn stops_a_helper_that_never_ends() {
        let t = Instant::now();
        assert!(output(Command::new("sleep").arg("30"), Duration::from_millis(200)).is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }
    #[test]
    fn measures_and_stops_a_growing_process() {
        assert!(footprint_kb(std::process::id()) > 500);
        let mut c = Command::new("sh");
        c.args(["-c", "x=aaaaaaaaaaaaaaaa; while [ ${#x} -lt 600000000 ]; do x=$x$x; done; exec sleep 30"]);
        let mut h = Helper::within(&mut c, 100 << 10).unwrap();
        let s = h.child.wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&s), Some(libc::SIGKILL));
    }
    #[test]
    fn returns_output_and_complaints() {
        assert_eq!(output(Command::new("echo").arg("hi"), Duration::from_secs(5)).unwrap(), b"hi\n");
        assert_eq!(output(Command::new("sh").args(["-c", "echo no >&2; exit 3"]), Duration::from_secs(5)).unwrap_err().to_string(), "no");
    }
}
