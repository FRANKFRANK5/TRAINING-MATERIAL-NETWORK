#!/usr/bin/env python3
"""
03_flow_control.py
------------------
How flow control REALLY works.

  PART A - Stop-and-Wait vs Sliding Window: why waiting for every ACK is slow.
  PART B - Receiver-advertised window (TCP's rwnd) with a ZERO WINDOW and window probes.
           Same scenario as script 02, but now NOTHING is dropped.
  PART C - The real thing: a real TCP connection on your machine. The server refuses to
           read, and you watch the operating system block the sender (back-pressure).

Run:   python3 03_flow_control.py
       python3 03_flow_control.py --part b --buffer 6 --send 5 --read 1
"""
import argparse
import select
import socket
import time

from labutil import banner, bar, pause, paint, wait


# ----------------------------------------------------------------------------
# PART A - Stop-and-Wait vs Sliding Window
# ----------------------------------------------------------------------------
def compare_windows(frames, one_way_ms, window):
    banner("PART A - STOP-AND-WAIT vs SLIDING WINDOW",
           f"{frames} frames | one-way delay {one_way_ms} ms | frame transmit time 1 ms")
    rtt = 2 * one_way_ms
    tx = 1                                      # 1 ms to put one frame on the wire

    # Stop-and-wait: each frame costs transmit + a whole round trip.
    sw_total = frames * (tx + rtt)
    # Sliding window: window frames per round trip (roughly).
    rounds = -(-frames // window)               # ceiling division
    win_total = rounds * (window * tx + rtt) if window * tx < rtt else frames * tx + rtt

    print("\n  Stop-and-Wait timeline (first 3 frames):")
    t = 0
    for n in range(1, 4):
        print(f"    t={t:>4} ms  send frame {n}")
        t += tx + rtt
        print(f"    t={t:>4} ms  ACK {n} arrives  (sender was idle for {rtt} ms)")
    print(f"    ... total for {frames} frames: {sw_total} ms")

    print(f"\n  Sliding Window (window = {window}): send {window} frames back-to-back, then ACKs stream in.")
    print(f"    total for {frames} frames: about {win_total} ms")

    speedup = sw_total / win_total
    util_sw = 100 * tx / (tx + rtt)
    util_win = min(100.0, 100 * window * tx / (tx + rtt))
    print(paint(f"\n  Link utilisation: Stop-and-Wait {util_sw:.1f}%   vs   Sliding Window {util_win:.1f}%", "green"))
    print(paint(f"  Sliding window is about {speedup:.0f}x faster on this link.", "green"))
    needed = 1 + rtt // tx
    print(f"  (To keep this link 100% busy the window must be about {needed} frames: the bandwidth-delay product.)")
    pause()


# ----------------------------------------------------------------------------
# PART B - receiver-advertised window
# ----------------------------------------------------------------------------
def advertised_window(buffer_slots, send_cap, read_per_tick, total, stall=(5, 8)):
    banner("PART B - FLOW CONTROL WITH AN ADVERTISED WINDOW (rwnd)",
           f"buffer = {buffer_slots} slots | sender can send {send_cap}/tick | "
           f"application reads {read_per_tick}/tick | {total} segments")
    print(f"\n  To make it interesting the receiving application gets BUSY during ticks {stall[0]}-{stall[1]}")
    print("  and reads nothing, so the buffer fills up completely.")
    print("\n  Every ACK carries 'rwnd' = the receiver's FREE buffer space.")
    print("  The sender never sends more than that. When rwnd = 0 it stops and only")
    print("  sends tiny probes until the receiver reopens the window.\n")
    pause()

    buffer = []
    delivered = 0
    next_seg = 1
    advertised = buffer_slots            # learned during the handshake
    tick = 0
    transmissions = 0
    zero_ticks = 0

    print(f"  {'tick':<5}{'rwnd known':<12}{'sender sends':<20}{'receiver buffer':<{buffer_slots + 12}}note")
    print("  " + "-" * (58 + buffer_slots))

    while delivered < total and tick < 500:
        tick += 1
        known = advertised
        note = ""
        sent_txt = "-"
        if known > 0 and next_seg <= total:
            n = min(send_cap, known, total - next_seg + 1)
            sent = list(range(next_seg, next_seg + n))
            next_seg += n
            transmissions += n
            buffer.extend(sent)                       # guaranteed to fit: we obeyed rwnd
            sent_txt = f"{sent[0]}..{sent[-1]}" if n > 1 else str(sent[0])
            if n < send_cap and next_seg <= total:
                note = f"limited by rwnd ({known})"
        elif known == 0:
            sent_txt = "probe (1 byte)"
            note = "ZERO WINDOW - waiting"
            zero_ticks += 1

        gauge = bar(len(buffer), buffer_slots) + (" FULL" if len(buffer) == buffer_slots else "")
        busy = stall[0] <= tick <= stall[1]
        if busy:
            note = (note + "  (app busy, not reading)").strip()
        else:
            for _ in range(read_per_tick):
                if buffer:
                    buffer.pop(0)
                    delivered += 1
        advertised = buffer_slots - len(buffer)       # this goes into the next ACK
        if known == 0 and advertised > 0:
            note += "  -> window update: rwnd reopened"

        line = f"  {tick:<5}{known:<12}{sent_txt:<20}{gauge:<{buffer_slots + 12}}{note}"
        print(paint(line, "yellow") if known == 0 else line)
        wait(0.25)

    print("\n  RESULT")
    print(f"    segments in the message ........ {total}")
    print(f"    segments transmitted ........... {transmissions}")
    print(paint("    segments dropped ............... 0", "green"))
    print(f"    ticks needed ................... {tick}   (ticks spent at zero window: {zero_ticks})")
    print("\n  Compare with script 02: same buffer, same speeds. There the sender wasted traffic and")
    print("  lost packets; here it was held back just enough. THAT is flow control.")
    pause()


# ----------------------------------------------------------------------------
# PART C - a real TCP connection and real back-pressure
# ----------------------------------------------------------------------------
def fill_until_blocked(sock, chunk):
    """Push data until the OS refuses (send would block). Returns bytes accepted."""
    total = 0
    while True:
        try:
            total += sock.send(chunk)
        except (BlockingIOError, InterruptedError):
            return total


def settle_and_fill(sock, chunk):
    """Fill, give the kernel a moment to move data along, fill again, until nothing more fits."""
    total = 0
    for _ in range(6):
        n = fill_until_blocked(sock, chunk)
        total += n
        time.sleep(0.1)
        if n == 0:
            break
    return total


def real_tcp():
    banner("PART C - THE REAL THING: TCP back-pressure on your own machine",
           "Server accepts the connection but REFUSES to read. How far can the client run ahead?")
    pause()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)      # small receive buffer
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)      # small send buffer
    cli.connect(srv.getsockname())
    conn, _ = srv.accept()
    cli.setblocking(False)
    conn.setblocking(False)

    print(f"\n  Connected: client {cli.getsockname()} -> server {srv.getsockname()}")
    print(f"  Server receive buffer ~ {conn.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)} bytes, "
          f"client send buffer ~ {cli.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)} bytes\n")

    chunk = b"A" * 1024
    sent = settle_and_fill(cli, chunk)
    read = 0
    print("  Client keeps pushing 1 KB chunks while the server application reads NOTHING...")
    print(paint(f"  -> the OS accepted {sent} bytes in total, then send() would BLOCK.", "yellow"))
    print("     That data sits in the server's receive buffer and the client's send buffer.")
    print("     The receiver's advertised window hit 0, so TCP stopped the sender. Nothing was lost.")
    pause()

    print(f"\n  Now the server application starts reading, 8 KB at a time:\n")
    print(f"  {'round':<7}{'server read (total)':<24}{'client sent (total)':<24}{'client is ahead by'}")
    print("  " + "-" * 70)
    print(f"  {0:<7}{read:<24}{sent:<24}{sent - read}")
    for rnd in range(1, 7):
        try:
            read += len(conn.recv(8192))
        except BlockingIOError:
            pass
        time.sleep(0.25)                               # window update travels back
        sent += settle_and_fill(cli, chunk)
        print(f"  {rnd:<7}{read:<24}{sent:<24}{sent - read}")
        wait(0.3)

    print(paint("\n  Look at the last column: it never runs away, it stays bounded.", "green"))
    print("  The client can only ever run ahead of the reader by about one window of data")
    print("  (the two buffers). The faster the server reads, the faster the client may send.")
    print("  That is flow control in the real world: the receiver sets the pace.")

    for sock in (cli, conn, srv):
        sock.close()
    print("\n  Watch it in Wireshark on the loopback interface with:  tcp.analysis.zero_window\n")


def main():
    parser = argparse.ArgumentParser(description="Flow control demo")
    parser.add_argument("--buffer", type=int, default=8)
    parser.add_argument("--send", type=int, default=4)
    parser.add_argument("--read", type=int, default=2)
    parser.add_argument("--packets", type=int, default=30)
    parser.add_argument("--delay", type=int, default=20, help="one-way delay in ms (part A)")
    parser.add_argument("--window", type=int, default=20, help="sliding window size (part A)")
    parser.add_argument("--stall-from", type=int, default=5, help="tick when the app gets busy (part B)")
    parser.add_argument("--stall-to", type=int, default=8, help="last busy tick (part B)")
    parser.add_argument("--part", choices=["a", "b", "c", "all"], default="all")
    parser.add_argument("--fast", action="store_true", help="no pauses/animation")
    args = parser.parse_args()

    if args.read < 1:
        parser.error("--read must be at least 1")
    if args.part in ("a", "all"):
        compare_windows(100, args.delay, args.window)
    if args.part in ("b", "all"):
        advertised_window(args.buffer, args.send, args.read, args.packets,
                          (args.stall_from, args.stall_to))
    if args.part in ("c", "all"):
        real_tcp()


if __name__ == "__main__":
    main()