#!/usr/bin/env python3
"""
02_buffer_overflow.py
---------------------
How does a RECEIVER BUFFER OVERFLOW happen when a fast sender talks to a slow receiver?

  PART A - Simulation, tick by tick. You SEE the buffer fill up and packets get dropped.
  PART B - The real thing: your operating system's UDP receive buffer overflows
           (and on Linux we read the kernel's own drop counter).

Note: this is the NETWORKING kind of buffer overflow (a queue runs out of space).
It is NOT the security bug where a program writes past the end of a memory buffer.

Run:   python3 02_buffer_overflow.py
       python3 02_buffer_overflow.py --buffer 6 --send 5 --read 1 --packets 40
"""
import argparse
import socket
import struct

from labutil import banner, bar, pause, paint, wait


# ----------------------------------------------------------------------------
# PART A - simulation
# ----------------------------------------------------------------------------
def simulate(buffer_slots, send_per_tick, read_per_tick, total_packets):
    banner("PART A - SIMULATION: fast sender, slow receiver, NO flow control",
           f"buffer = {buffer_slots} slots | sender sends {send_per_tick}/tick | "
           f"application reads {read_per_tick}/tick | message = {total_packets} packets")
    print("\n  Each tick: the sender blasts packets -> they land in the receiver's buffer ->")
    print("  the application removes a few. Packets that find the buffer FULL are lost,")
    print("  and the sender (having no feedback) must retransmit them later.\n")
    pause()

    buffer, retransmit_queue = [], []
    delivered = set()
    next_new = 1
    transmissions = drops = 0
    tick = 0

    print(f"  {'tick':<5}{'sender sends':<22}{'receiver buffer':<{buffer_slots + 12}}{'dropped':<16}delivered")
    print("  " + "-" * (56 + buffer_slots))

    while (len(delivered) < total_packets or buffer) and tick < 500:
        tick += 1
        to_send = []
        while retransmit_queue and len(to_send) < send_per_tick:
            to_send.append(retransmit_queue.pop(0))
        while next_new <= total_packets and len(to_send) < send_per_tick:
            to_send.append(next_new)
            next_new += 1

        dropped_now = []
        for pkt in to_send:
            transmissions += 1
            if len(buffer) < buffer_slots:
                buffer.append(pkt)
            else:
                dropped_now.append(pkt)
                retransmit_queue.append(pkt)
        drops += len(dropped_now)

        gauge = bar(len(buffer), buffer_slots)
        full = " FULL!" if len(buffer) == buffer_slots else ""
        for _ in range(read_per_tick):
            if buffer:
                delivered.add(buffer.pop(0))

        sent_txt = ",".join(map(str, to_send)) or "-"
        drop_txt = ",".join(map(str, dropped_now)) or "-"
        line = f"  {tick:<5}{sent_txt:<22}{gauge + full:<{buffer_slots + 12}}{drop_txt:<16}{len(delivered)}/{total_packets}"
        print(paint(line, "red") if dropped_now else line)
        wait(0.25)

    waste = transmissions - total_packets
    print("\n  RESULT")
    print(f"    packets in the message ........ {total_packets}")
    print(f"    packets actually transmitted ... {transmissions}")
    print(f"    packets dropped (overflow) ..... {drops}")
    print(paint(f"    wasted transmissions ........... {waste}  "
                f"({100 * waste / total_packets:.0f}% extra traffic)", "red"))
    print(f"    ticks needed ................... {tick}")
    print("\n  Lesson: the receiver was never going to be able to keep up at that speed,")
    print("  so most of the sender's effort was thrown away. Flow control (script 03) fixes this.")
    pause()


# ----------------------------------------------------------------------------
# PART B - the real operating-system buffer
# ----------------------------------------------------------------------------
def udp_rcvbuf_errors():
    """Linux only: the kernel's counter of datagrams dropped because the receive buffer was full."""
    try:
        with open("/proc/net/snmp") as fh:
            rows = [line.split() for line in fh if line.startswith("Udp:")]
        header, values = rows[0], rows[1]
        return int(values[header.index("RcvbufErrors")])
    except Exception:
        return None


def real_overflow(count):
    banner("PART B - THE REAL THING: overflowing an OS socket buffer (UDP on localhost)",
           "We shrink the receiver's buffer, send a burst, and only THEN start reading.")
    pause()

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)     # ask for a tiny buffer
    rx.bind(("127.0.0.1", 0))
    actual = rx.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    addr = rx.getsockname()

    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    before = udp_rcvbuf_errors()

    print(f"\n  Receiver buffer size the OS actually gave us: {actual} bytes")
    print(f"  Sender fires {count} datagrams of ~1000 bytes without waiting...")
    for i in range(count):
        tx.sendto(struct.pack("!I", i) + b"x" * 1000, addr)

    print("  Now the receiving application wakes up and reads what survived...\n")
    rx.settimeout(0.3)
    received = []
    while True:
        try:
            data, _ = rx.recvfrom(2048)
            received.append(struct.unpack("!I", data[:4])[0])
        except socket.timeout:
            break
    after = udp_rcvbuf_errors()

    lost = count - len(received)
    print(f"    sent ......... {count}")
    print(f"    received ..... {len(received)}   (packet numbers: {received[:12]}{'...' if len(received) > 12 else ''})")
    print(paint(f"    LOST ......... {lost}   <- dropped by the kernel, silently, because the buffer was full", "red"))
    if before is not None and after is not None:
        print(f"    kernel counter 'RcvbufErrors' went from {before} to {after}  (+{after - before})")
        print("    (you can watch it yourself:  grep Udp: /proc/net/snmp)")
    else:
        print("    (kernel drop counter is only readable on Linux; the loss above is still real)")
    print("\n  Important: UDP has no flow control, so nobody told the sender to slow down.")
    print("  TCP avoids this by advertising its free buffer space in every ACK (script 03, part B).")
    print("  Note: Windows/macOS size their buffers differently, so fewer packets may be lost there.\n")


def main():
    parser = argparse.ArgumentParser(description="Receiver buffer overflow demo")
    parser.add_argument("--buffer", type=int, default=8, help="receiver buffer slots (simulation)")
    parser.add_argument("--send", type=int, default=4, help="packets sent per tick")
    parser.add_argument("--read", type=int, default=2, help="packets the app reads per tick")
    parser.add_argument("--packets", type=int, default=30, help="packets in the message")
    parser.add_argument("--burst", type=int, default=500, help="datagrams in the real-socket burst")
    parser.add_argument("--part", choices=["a", "b", "all"], default="all")
    parser.add_argument("--fast", action="store_true", help="no pauses/animation")
    args = parser.parse_args()

    if args.read < 1:
        parser.error("--read must be at least 1 or the buffer never drains")
    if args.part in ("a", "all"):
        simulate(args.buffer, args.send, args.read, args.packets)
    if args.part in ("b", "all"):
        real_overflow(args.burst)


if __name__ == "__main__":
    main()