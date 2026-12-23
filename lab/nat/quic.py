"""One side of a p2p-chat pair in the NAT lab; run-quic.sh starts it through run.sh.

quic.py batch <server role>     p2p-chat --batch, then prints the client's batch line
quic.py fallback <server role>  chat lines through a direct path that gets blocked

The server side listens and writes its NodeId to $PAIR_DIR/server.id; the
other side dials it over the relay that runs on the public host. Both print
one `result ...` line, which run-quic.sh collects.
"""
import os
import re
import subprocess
import sys
import threading
import time

CHAT = "/lab/bin/p2p-chat"
pair_dir = os.environ["PAIR_DIR"]
role, nat = os.environ["ROLE"], os.environ["NAT"]
done = os.path.join(pair_dir, "done")


def wait_for(path, limit, pattern=None):
    """The file's text (or the first match of pattern in it) once it exists, None after limit seconds."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        try:
            with open(path) as f:
                text = f.read()
        except FileNotFoundError:
            text = None
        if text is not None:
            if pattern is None:
                return text.strip()
            m = re.search(pattern, text)
            if m:
                return m.group(1)
        time.sleep(0.05)
    return None


def write_atomic(path, text):
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.rename(path + ".tmp", path)


def server(relay):
    err_path = os.path.join(pair_dir, "listen.err")
    with open(err_path, "w") as err:
        p = subprocess.Popen(
            [CHAT, "listen", "--key", os.path.join(pair_dir, role + ".key"), "--relay", relay, "--allow-any"],
            stdout=subprocess.DEVNULL,
            stderr=err,
        )
    node = wait_for(err_path, 10, r"node id (\S+) on udp")
    if node is None:
        p.kill()
        print(open(err_path).read())
        print("result server=no-node-id")
        return 1
    write_atomic(os.path.join(pair_dir, "server.id"), node)
    wait_for(done, 50)
    alive = p.poll() is None
    p.kill()
    print(open(err_path).read(), end="")
    print("result server=" + ("up" if alive else "exited"))
    return 0 if alive else 1


def batch(relay, node):
    p = subprocess.run(
        [CHAT, "connect", node, "--key", os.path.join(pair_dir, role + ".key"), "--relay", relay,
         "--batch", "20", "--wait", "10"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    print(p.stderr, end="")
    line = p.stdout.strip()
    print(line)
    print("result exit=%d %s" % (p.returncode, line.removeprefix("batch ") if line else "no-batch-line"))
    return p.returncode


def fallback(relay, node):
    """Sends a line every 100 ms. Once the path is direct, has run-quic.sh drop this
    side's UDP except to the public host, keeps sending 8 s and checks every echo."""
    p = subprocess.Popen(
        [CHAT, "connect", node, "--key", os.path.join(pair_dir, role + ".key"), "--relay", relay],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    paths = []  # (monotonic time, "relay" or "direct")
    echoes = []

    def read_err():
        for line in p.stderr:
            print(line, end="", flush=True)
            m = re.match(r"path to \S+: (relay|direct) ", line)
            if m:
                paths.append((time.monotonic(), m.group(1)))

    def read_out():
        for line in p.stdout:
            echoes.append(line.rstrip("\n"))

    for f in (read_err, read_out):
        threading.Thread(target=f, daemon=True).start()
    sent = 0

    def send_for(seconds, stop=lambda: False):
        nonlocal sent
        end = time.monotonic() + seconds
        while time.monotonic() < end and not stop() and p.poll() is None:
            p.stdin.write("line %d\n" % sent)
            p.stdin.flush()
            sent += 1
            time.sleep(0.1)

    start = time.monotonic()
    send_for(10, lambda: any(k == "direct" for _, k in paths))
    direct = any(k == "direct" for _, k in paths)
    blocked_at = None
    if direct:
        write_atomic(os.path.join(pair_dir, "block"), "%s %s\n" % (role, nat))
        if wait_for(os.path.join(pair_dir, "blocked"), 5) is not None:
            blocked_at = time.monotonic()
    send_for(8)
    try:
        p.stdin.close()
        code = p.wait(timeout=15)
    except (BrokenPipeError, subprocess.TimeoutExpired):
        p.kill()
        code = -1
    time.sleep(0.2)
    intact = echoes == ["line %d" % i for i in range(sent)]
    back = [t for t, k in paths if k == "relay" and blocked_at is not None and t >= blocked_at]
    if not direct:
        outcome = "relay-only"
    elif blocked_at is None:
        outcome = "block-failed"
    elif not back:
        outcome = "no-fallback"
    else:
        outcome = "fell-back"
    direct_ms = next((int((t - start) * 1000) for t, k in paths if k == "direct"), None)
    print(
        "result exit=%d outcome=%s intact=%s sent=%d echoed=%d direct_ms=%s fallback_ms=%s"
        % (code, outcome, "yes" if intact else "no", sent, len(echoes),
           direct_ms if direct_ms is not None else "-",
           int((back[0] - blocked_at) * 1000) if back else "-")
    )
    return 0 if code == 0 and intact and outcome in ("relay-only", "fell-back") else 1


def main():
    mode, server_role = sys.argv[1], sys.argv[2]
    relay = wait_for(os.path.join(pair_dir, "..", "public.log"), 10, r"rawayan-relay: relay (\S+)")
    if relay is None:
        print("result no-relay-address")
        return 1
    if role == server_role:
        return server(relay)
    try:
        node = wait_for(os.path.join(pair_dir, "server.id"), 15)
        if node is None:
            print("result no-server-id")
            return 1
        return {"batch": batch, "fallback": fallback}[mode](relay, node)
    finally:
        write_atomic(done, "")


sys.exit(main())
