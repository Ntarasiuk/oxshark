"""Runs a command that may loop forever or allocate without end, as tshark does on some captures."""
import atexit, ctypes, os, signal, subprocess, sys, threading, time

CEILING = int(os.environ.get("OXSHARK_HELPER_MB", 2048)) << 20
os.environ.setdefault("OXSHARK_HELPER_MB", "2048")
running = set()

def footprint(pid):
    """Bytes held, counting compressed and swapped memory, which resident size leaves out."""
    if sys.platform == "darwin":
        b = (ctypes.c_uint64 * 64)()
        # RUSAGE_INFO_V2: a 16-byte UUID, then 64-bit counters; ri_phys_footprint is the eighth.
        return b[9] if ctypes.CDLL(None).proc_pid_rusage(pid, 2, b) == 0 else 0
    try: return sum(int(l.split()[1]) << 10 for l in open(f"/proc/{pid}/status") if l.startswith(("VmRSS:", "VmSwap:")))
    except OSError: return 0

def kill(p):
    try: os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError): pass

def watch():
    while True:
        time.sleep(0.1)
        for p in list(running):
            if footprint(p.pid) > CEILING: kill(p)

threading.Thread(target=watch, daemon=True).start()
atexit.register(lambda: [kill(p) for p in list(running)])
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

def run(cmd, limit):
    """(stdout, stderr, exit code), or None if the command had to be killed."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    running.add(p)
    try: out, err = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired: out = None
    finally: kill(p); p.wait(); running.discard(p)
    return None if out is None or p.returncode == -signal.SIGKILL else (out, err, p.returncode)
