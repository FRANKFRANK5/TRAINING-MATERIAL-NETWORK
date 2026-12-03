#!/usr/bin/env python3
"""
05_tcp_handshake.py
-------------------
Watch the TCP three-way handshake (and the four-way close) REALLY happen.

  PART 1 - "mini-TCP": two threads exchange real packets over UDP on localhost.
           Each packet carries a hand-built header with SEQ, ACK and flags (SYN, ACK, PSH, FIN).
           You see every state change: LISTEN -> SYN_RCVD -> ESTABLISHED -> ... -> CLOSED.
           Use --lose-synack to watch a lost packet get retransmitted after a timeout.

  PART 2 - the REAL operating-system TCP. We open an ordinary TCP connection and
           (a) prove the kernel finishes the handshake before accept() is even called,
           (b) on Linux with root, capture the REAL SYN / SYN-ACK / ACK / FIN packets
               from the loopback interface and print them.

Run:   python3 05_tcp_handshake.py
       python3 05_tcp_handshake.py --part 1 --lose-synack
       sudo python3 05_tcp_handshake.py --part 2        (Linux: also shows the real packets)
"""
import argparse
import socket
import struct
import threading
import time

from labutil import banner, pause, paint, wait

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
FLAG_NAMES = [(SYN, "SYN"), (ACK, "ACK"), (PSH, "PSH"), (FIN, "FIN"), (RST, "RST")]
HEADER = "!HHIIBH"                       # src port, dst port, seq, ack, flags, window

print_lock = threading.Lock()


def flags_text(flags):
    return "+".join(name for bit, name in FLAG_NAMES if flags & bit) or "-"


def pack(sport, dport, seq, ack, flags, payload=b"", window=65535):
    return struct.pack(HEADER, sport, dport, seq, ack, flags, window) + payload


def unpack(data):
    sport, dport, seq, ack, flags, window = struct.unpack(HEADER, data[:struct.calcsize(HEADER)])
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": flags,
            "window": window, "payload": data[struct.calcsize(HEADER):]}


def say(side, text, color="reset"):
    tag = "CLIENT" if side == "client" else "SERVER"
    paint_color = "cyan" if side == "client" else "magenta"
    with print_lock:
        print(f"  {paint(tag, paint_color)}  {text}" if color == "reset" else
              f"  {paint(tag, paint_color)}  {paint(text, color)}")


def state(side, old, new):
    say(side, f"state: {old}  ->  {new}", "yellow")
    wait(0.5)


def describe(arrow, pkt, note=""):
    extra = f"  len={len(pkt['payload'])}" if pkt["payload"] else ""
    say("client" if arrow.startswith("C") else "server",
        f"{arrow}  [{flags_text(pkt['flags']):<8}] seq={pkt['seq']:<6} ack={pkt['ack']:<6}{extra}  {note}")
    wait(0.5)


# ----------------------------------------------------------------------------
# PART 1 - mini-TCP over UDP
# ----------------------------------------------------------------------------
def xmit(sock, side, raw, port, note=""):
    """Print the packet FIRST, then send it (so the output order matches reality)."""
    describe("C -> S" if side == "client" else "S -> C", unpack(raw), note)
    sock.sendto(raw, ("127.0.0.1", port))


def mini_server(sock, sport, cport, lose_synack):
    st = "CLOSED"

    def goto(new):
        nonlocal st
        state("server", st, new)
        st = new

    def send(flags, seq, ack, payload=b"", note=""):
        xmit(sock, "server", pack(sport, cport, seq, ack, flags, payload), cport, note)

    goto("LISTEN")
    isn = 7000                                            # server's initial sequence number
    dropped_once = False
    while True:                                           # wait for a SYN
        pkt = unpack(sock.recvfrom(2048)[0])
        if not pkt["flags"] & SYN:
            continue
        if st == "LISTEN":
            goto("SYN_RCVD")
        if lose_synack and not dropped_once:
            dropped_once = True
            say("server", f"S -> C  [SYN+ACK ] seq={isn:<6} ack={pkt['seq'] + 1:<6}   X  LOST IN THE NETWORK!", "red")
            continue
        send(SYN | ACK, isn, pkt["seq"] + 1, note="(OK, I accept; here is MY sequence number)")
        break
    client_seq = pkt["seq"] + 1
    server_seq = isn + 1                                  # the SYN used up one sequence number

    pkt = unpack(sock.recvfrom(2048)[0])                  # third packet: the ACK
    assert pkt["flags"] & ACK and pkt["ack"] == isn + 1, "bad handshake ACK"
    goto("ESTABLISHED")
    say("server", "*** CONNECTION OPEN: both sides know each other's sequence numbers ***", "green")

    pkt = unpack(sock.recvfrom(2048)[0])                  # the request
    client_seq = pkt["seq"] + len(pkt["payload"])
    answer = b"HTTP/1.1 200 OK  hello from mini-TCP!"
    send(PSH | ACK, server_seq, client_seq, answer, "(ACKs the request AND carries the answer)")
    server_seq += len(answer)

    unpack(sock.recvfrom(2048)[0])                        # client ACKs our data

    pkt = unpack(sock.recvfrom(2048)[0])                  # four-way close starts: client FIN
    assert pkt["flags"] & FIN
    client_seq = pkt["seq"] + 1                           # FIN uses one sequence number
    send(ACK, server_seq, client_seq, note="(ACK for the client's FIN)")
    goto("CLOSE_WAIT")
    say("server", "(server app finishes its own work, then closes)")
    wait(0.5)
    send(FIN | ACK, server_seq, client_seq, note="(server has no more data either)")
    goto("LAST_ACK")
    unpack(sock.recvfrom(2048)[0])                        # final ACK
    goto("CLOSED")


def mini_client(sock, cport, sport):
    st = "CLOSED"

    def goto(new):
        nonlocal st
        state("client", st, new)
        st = new

    def send(flags, seq, ack, payload=b"", note=""):
        xmit(sock, "client", pack(cport, sport, seq, ack, flags, payload), sport, note)

    time.sleep(0.3)                                       # let the server reach LISTEN
    isn = 1000                                            # client's initial sequence number
    sock.settimeout(1.0)
    goto("SYN_SENT")
    attempts = 0
    while True:
        attempts += 1
        send(SYN, isn, 0, note="(let's talk! here is MY sequence number)" if attempts == 1
             else f"(RETRANSMIT #{attempts - 1}: no answer, so try again)")
        try:
            pkt = unpack(sock.recvfrom(2048)[0])
            break
        except socket.timeout:
            say("client", "...timeout: nothing came back within 1 second", "red")
    assert pkt["flags"] == SYN | ACK and pkt["ack"] == isn + 1, "bad SYN-ACK"
    server_seq = pkt["seq"] + 1
    client_seq = isn + 1
    send(ACK, client_seq, server_seq, note="(I got your SYN+ACK. Handshake complete!)")
    goto("ESTABLISHED")

    request = b"GET /hello"
    send(PSH | ACK, client_seq, server_seq, request, f"data: {request.decode()!r}")
    client_seq += len(request)

    pkt = unpack(sock.recvfrom(2048)[0])                  # the answer
    say("client", f"(received answer: {pkt['payload'].decode()!r})")
    server_seq = pkt["seq"] + len(pkt["payload"])
    send(ACK, client_seq, server_seq, note="(ACK the answer)")

    send(FIN | ACK, client_seq, server_seq, note="(I am done sending)")     # four-way close
    goto("FIN_WAIT_1")
    client_seq += 1
    unpack(sock.recvfrom(2048)[0])                        # ACK for my FIN
    goto("FIN_WAIT_2")
    pkt = unpack(sock.recvfrom(2048)[0])                  # server FIN
    assert pkt["flags"] & FIN
    server_seq = pkt["seq"] + 1
    send(ACK, client_seq, server_seq, note="(final ACK)")
    goto("TIME_WAIT")
    say("client", "waiting in TIME_WAIT (real TCP waits ~60 s in case the last ACK is lost; we wait 1 s)")
    wait(1.0)
    goto("CLOSED")


def part1(lose_synack):
    banner("PART 1 - mini-TCP: A REAL HANDSHAKE BETWEEN TWO PROGRAMS",
           "Real packets with real SEQ/ACK numbers over UDP on localhost")
    print("""
  Three-way handshake:                      Four-way close:
     client           server                   client           server
       | --- SYN ------> |  "can we talk?"       | --- FIN ------> |  "I'm done"
       | <-- SYN+ACK --- |  "yes, my seq is..."  | <-- ACK ------- |  "noted"
       | --- ACK ------> |  "great, go!"         | <-- FIN ------- |  "me too"
                                                 | --- ACK ------> |  "bye"
  SYN and FIN each use up ONE sequence number. Data uses one per byte.
""")
    if lose_synack:
        print(paint("  --lose-synack is ON: the first SYN+ACK will be 'lost' to show retransmission.\n", "red"))
    pause()

    s_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s_sock.bind(("127.0.0.1", 0))
    c_sock.bind(("127.0.0.1", 0))
    sp, cp = s_sock.getsockname()[1], c_sock.getsockname()[1]
    print(f"  server listens on 127.0.0.1:{sp}   client uses 127.0.0.1:{cp}\n")

    errors = []

    def run(fn, *args):
        try:
            fn(*args)
        except Exception as exc:                          # show problems instead of hanging
            errors.append(exc)
            say("server", f"error: {exc!r}", "red")

    ts = threading.Thread(target=run, args=(mini_server, s_sock, sp, cp, lose_synack))
    tc = threading.Thread(target=run, args=(mini_client, c_sock, cp, sp))
    ts.start()
    tc.start()
    ts.join(20)
    tc.join(20)
    s_sock.close()
    c_sock.close()
    if errors:
        print(paint("\n  Something went wrong (see above).", "red"))
    else:
        print(paint("\n  Both sides ended in CLOSED. Every step above was a real packet.\n", "green"))
    pause()


# ----------------------------------------------------------------------------
# PART 2 - the real operating-system handshake
# ----------------------------------------------------------------------------
def sniff(server_port, stop_event, captured, ready_event, status):
    """Linux + root only: capture real TCP packets on the loopback interface."""
    try:
        raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        raw.bind(("lo", 0))
    except (AttributeError, PermissionError, OSError) as exc:
        status.append(f"{type(exc).__name__}: {exc}")
        ready_event.set()
        return
    raw.settimeout(0.2)
    ready_event.set()
    while not stop_event.is_set():
        try:
            data, addr = raw.recvfrom(65535)
        except socket.timeout:
            continue
        if len(data) < 14 + 20 + 20 or data[12:14] != b"\x08\x00":
            continue
        ihl = (data[14] & 0x0F) * 4
        if data[14 + 9] != 6:                             # not TCP
            continue
        tcp = data[14 + ihl:]
        sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
        flags = tcp[13]
        header_len = (tcp[12] >> 4) * 4
        total_len = struct.unpack("!H", data[16:18])[0]
        payload_len = total_len - ihl - header_len
        if server_port in (sport, dport):
            captured.append((sport, dport, seq, ack, flags, payload_len, addr[2]))
    raw.close()


def print_capture(captured, server_port):
    if not captured:
        print("  (no packets captured)")
        return
    # On loopback every packet is seen twice (leaving and arriving). Keep the "outgoing" copy.
    rows = [c for c in captured if c[6] == 4]               # 4 = PACKET_OUTGOING
    if not rows:                                            # other systems: drop consecutive repeats
        rows = [c for i, c in enumerate(captured) if i == 0 or c != captured[i - 1]]

    # Wireshark-style RELATIVE sequence numbers (counted from each side's first packet)
    base_seq = {}
    for sport, _dport, seq, _ack, _flags, _plen, _kind in rows:
        base_seq.setdefault(sport, seq)
    print(f"\n  {'#':<4}{'direction':<24}{'flags':<12}{'rel seq':<10}{'rel ack':<10}{'len'}")
    print("  " + "-" * 62)
    for n, (sport, dport, seq, ack, flags, plen, _kind) in enumerate(rows, 1):
        who = "client -> server" if dport == server_port else "server -> client"
        rel_seq = seq - base_seq[sport]
        rel_ack = (ack - base_seq.get(dport, ack)) if flags & ACK else 0
        color = "green" if flags & SYN else ("red" if flags & FIN else "reset")
        row = f"  {n:<4}{who:<24}{flags_text(flags):<12}{rel_seq:<10}{rel_ack:<10}{plen}"
        print(paint(row, color) if color != "reset" else row)


def part2():
    banner("PART 2 - THE REAL OPERATING-SYSTEM HANDSHAKE",
           "Ordinary TCP sockets. The kernel does the handshake for us.")
    pause()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    captured, status = [], []
    stop, ready = threading.Event(), threading.Event()
    thread = threading.Thread(target=sniff, args=(port, stop, captured, ready, status), daemon=True)
    thread.start()
    ready.wait(2)
    time.sleep(0.2)

    print(f"\n  Server called listen() on 127.0.0.1:{port}  (state: LISTEN). It has NOT called accept() yet.")
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t0 = time.perf_counter()
    cli.connect(("127.0.0.1", port))
    ms = (time.perf_counter() - t0) * 1000
    print(paint(f"  Client connect() RETURNED after {ms:.2f} ms - and the server still hasn't called accept()!", "green"))
    print("  -> the kernel already did SYN, SYN+ACK, ACK and parked the connection in the accept queue.")
    print(f"     client socket: {cli.getsockname()}  <->  {cli.getpeername()}")
    pause()

    conn, addr = srv.accept()
    print(f"\n  Now the server calls accept() and instantly gets the finished connection from {addr}.")
    cli.sendall(b"hello over real TCP")
    print(f"  server received: {conn.recv(100)!r}")
    cli.close()
    time.sleep(0.1)
    conn.close()
    srv.close()
    time.sleep(0.3)
    stop.set()
    thread.join(1)

    if status:
        print(paint("\n  (Packet capture not available here: " + status[0] + ")", "yellow"))
        print("  It needs Linux and root:  sudo python3 05_tcp_handshake.py --part 2")
        print("  Or watch the same thing with a tool, in another terminal BEFORE running this:")
        print(f"      sudo tcpdump -i lo -n 'tcp and port <the port above>'")
        print("      Wireshark: capture on 'Loopback', filter  tcp.flags.syn==1  or  tcp.port==<port>")
    else:
        print(paint("\n  REAL packets captured from the loopback interface:", "cyan"))
        print_capture(captured, port)
        print("\n  Rows 1-3 are the handshake: SYN, SYN+ACK, ACK. The last rows are the FIN/ACK close.")
        print("  (Sequence numbers are shown relative, like Wireshark does, so they start near 0.)")
    print()


def main():
    parser = argparse.ArgumentParser(description="TCP handshake demo")
    parser.add_argument("--part", choices=["1", "2", "all"], default="all")
    parser.add_argument("--lose-synack", action="store_true", help="drop the first SYN+ACK (part 1)")
    parser.add_argument("--fast", action="store_true", help="no pauses/animation")
    args = parser.parse_args()

    if args.part in ("1", "all"):
        part1(args.lose_synack)
    if args.part in ("2", "all"):
        part2()


if __name__ == "__main__":
    main()