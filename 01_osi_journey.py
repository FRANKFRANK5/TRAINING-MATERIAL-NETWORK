#!/usr/bin/env python3
"""
01_osi_journey.py
-----------------
Follow ONE message from a sender to a receiver.

  1. ENCAPSULATION   - the sender wraps the data layer by layer (7 -> 1)
  2. INTERCONNECTION - the frame crosses a hub, a switch, a router and an
                       application gateway; each device understands a different layer
  3. DECAPSULATION   - the receiver unwraps it layer by layer (1 -> 7)

The headers are REAL binary headers (Ethernet, IPv4, TCP) built with struct,
including real checksums, so students can see actual bytes.

Run:   python3 01_osi_journey.py
       python3 01_osi_journey.py --message "Hi from class!"
"""
import argparse
import socket
import struct
import zlib

from labutil import banner, hexdump, inet_checksum, pause, paint

# ----------------------------------------------------------------------------
# Addresses of everything on our little teaching network
# ----------------------------------------------------------------------------
SENDER_MAC = "aa:aa:aa:00:00:01"
ROUTER_LAN_MAC = "bb:bb:bb:00:00:01"    # router port facing the sender
ROUTER_WAN_MAC = "bb:bb:bb:00:00:02"    # router port facing the gateway
GATEWAY_MAC = "cc:cc:cc:00:00:01"
RECEIVER_MAC = "dd:dd:dd:00:00:01"

SENDER_IP, RECEIVER_IP = "192.168.1.10", "10.0.0.20"
SENDER_PORT, RECEIVER_PORT = 51514, 80
XOR_KEY = 0x5A                           # toy "encryption" for the presentation layer
SESSION_ID = 0x2A2A

LAYER_COLOR = {7: "red", 6: "yellow", 5: "green", 4: "cyan",
               3: "blue", 2: "magenta", 1: "grey"}
TCP_FLAGS = {0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH", 0x10: "ACK"}


# ----------------------------------------------------------------------------
# Small conversion helpers
# ----------------------------------------------------------------------------
def mac_b(text):
    return bytes.fromhex(text.replace(":", ""))


def mac_s(raw):
    return ":".join(f"{x:02x}" for x in raw)


def flag_names(value):
    return "+".join(name for bit, name in TCP_FLAGS.items() if value & bit) or "none"


# ----------------------------------------------------------------------------
# Builders (what the sender does) and parsers (what receivers/routers do)
# ----------------------------------------------------------------------------
def build_tcp(src_ip, dst_ip, payload, sport, dport, seq, ack, flags, window=65535):
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, window, 0, 0)
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + \
        struct.pack("!BBH", 0, 6, len(header) + len(payload))
    csum = inet_checksum(pseudo + header + payload)
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, window, csum, 0)
    return header + payload


def parse_tcp(segment, src_ip, dst_ip):
    sport, dport, seq, ack, _off, flags, window, csum, _urg = struct.unpack("!HHIIBBHHH", segment[:20])
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + \
        struct.pack("!BBH", 0, 6, len(segment))
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": flags,
            "window": window, "csum": csum, "csum_ok": inet_checksum(pseudo + segment) == 0,
            "payload": segment[20:]}


def build_ip(src, dst, payload, ttl=64, ident=0x1C46, proto=6):
    total = 20 + len(payload)
    fmt = "!BBHHHBBH4s4s"
    header = struct.pack(fmt, 0x45, 0, total, ident, 0x4000, ttl, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    csum = inet_checksum(header)
    header = struct.pack(fmt, 0x45, 0, total, ident, 0x4000, ttl, proto, csum,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def parse_ip(packet):
    (_vihl, _tos, total, ident, _frag, ttl, proto, csum, src, dst) = \
        struct.unpack("!BBHHHBBH4s4s", packet[:20])
    return {"total": total, "ident": ident, "ttl": ttl, "proto": proto, "csum": csum,
            "csum_ok": inet_checksum(packet[:20]) == 0,
            "src": socket.inet_ntoa(src), "dst": socket.inet_ntoa(dst),
            "payload": packet[20:total]}


def build_eth(dst_mac, src_mac, payload):
    body = mac_b(dst_mac) + mac_b(src_mac) + struct.pack("!H", 0x0800) + payload
    return body + struct.pack("<I", zlib.crc32(body))        # last 4 bytes = FCS


def parse_eth(frame):
    body, fcs = frame[:-4], frame[-4:]
    return {"dst": mac_s(body[0:6]), "src": mac_s(body[6:12]),
            "ethertype": struct.unpack("!H", body[12:14])[0],
            "fcs_ok": struct.pack("<I", zlib.crc32(body)) == fcs,
            "payload": body[14:]}


def xor_bytes(data):
    return bytes(b ^ XOR_KEY for b in data)


def to_text(frame):
    """Peel a frame all the way up to the HTTP text (used by the gateway)."""
    eth = parse_eth(frame)
    ip = parse_ip(eth["payload"])
    tcp = parse_tcp(ip["payload"], ip["src"], ip["dst"])
    session_payload = tcp["payload"][8:]                       # drop 8-byte session header
    return xor_bytes(session_payload).decode("utf-8", "replace")


# ----------------------------------------------------------------------------
# Pretty printing
# ----------------------------------------------------------------------------
def show_layer(number, name, pdu, job, fields, data):
    color = LAYER_COLOR[number]
    print()
    print(paint(f"  LAYER {number} - {name}      (unit of data: {pdu})", color))
    print(paint("  " + "-" * 68, "grey"))
    print(f"  Job: {job}")
    for key, value in fields:
        print(f"    {key:<20}{value}")
    print(f"  Size now: {len(data)} bytes")
    print(hexdump(data))
    pause()


def show_device(name, layer, color, lines):
    print()
    print(paint(f"  >>> {name}   (works at Layer {layer})", color))
    for line in lines:
        print(f"      {line}")
    pause()


# ----------------------------------------------------------------------------
# PART 1 - the sender wraps the data
# ----------------------------------------------------------------------------
def sender(message):
    banner("PART 1 - THE SENDER  (encapsulation, layer 7 down to layer 1)",
           f"{SENDER_IP}:{SENDER_PORT}  -->  {RECEIVER_IP}:{RECEIVER_PORT}")
    print(f"\n  The user typed:  {message!r}")
    pause()

    # Layer 7 - application: an HTTP request
    body = message.encode()
    http = (f"POST /message HTTP/1.1\r\nHost: receiver.local\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{message}").encode()
    show_layer(7, "APPLICATION", "data",
               "The app speaks its own protocol. Here: HTTP.",
               [("protocol", "HTTP/1.1 POST /message")], http)

    # Layer 6 - presentation: encoding + (toy) encryption
    encrypted = xor_bytes(http)
    show_layer(6, "PRESENTATION", "data",
               "Translate / compress / encrypt. Here: UTF-8 text, then toy XOR 'encryption'.",
               [("encoding", "UTF-8"), ("encryption", f"XOR with key 0x{XOR_KEY:02X} (toy!)")],
               encrypted)

    # Layer 5 - session: dialog tag
    session = struct.pack("!4sHH", b"SESS", SESSION_ID, 1) + encrypted
    show_layer(5, "SESSION", "data",
               "Open, manage and close the dialog between the two apps.",
               [("session id", f"0x{SESSION_ID:04X}"), ("dialog step", "1")], session)

    # Layer 4 - transport: TCP segment
    segment = build_tcp(SENDER_IP, RECEIVER_IP, session, SENDER_PORT, RECEIVER_PORT,
                        seq=1000, ack=5000, flags=0x18)
    t = parse_tcp(segment, SENDER_IP, RECEIVER_IP)
    show_layer(4, "TRANSPORT", "segment",
               "Port numbers pick the application; sequence numbers give reliability.",
               [("source port", t["sport"]), ("destination port", t["dport"]),
                ("sequence number", t["seq"]), ("ack number", t["ack"]),
                ("flags", flag_names(t["flags"])), ("window (rwnd)", t["window"]),
                ("checksum", f"0x{t['csum']:04x}")], segment)

    # Layer 3 - network: IP packet
    packet = build_ip(SENDER_IP, RECEIVER_IP, segment)
    i = parse_ip(packet)
    show_layer(3, "NETWORK", "packet",
               "Logical addressing + routing across networks.",
               [("source IP", i["src"]), ("destination IP", i["dst"]),
                ("TTL", i["ttl"]), ("protocol", "6 (TCP)"),
                ("header checksum", f"0x{i['csum']:04x}")], packet)

    # Layer 2 - data link: Ethernet frame (first hop goes to the ROUTER's MAC)
    frame = build_eth(ROUTER_LAN_MAC, SENDER_MAC, packet)
    e = parse_eth(frame)
    show_layer(2, "DATA LINK", "frame",
               "Physical addressing on ONE local link, plus error detection (FCS).",
               [("destination MAC", e["dst"] + "   <- the ROUTER, not the final host!"),
                ("source MAC", e["src"]), ("type", "0x0800 (IPv4)"),
                ("FCS (CRC-32)", "last 4 bytes")], frame)

    # Layer 1 - physical: bits
    bits = "".join(f"{b:08b}" for b in frame)
    wave = "".join("‾‾" if b == "1" else "__" for b in bits[:32])
    print()
    print(paint("  LAYER 1 - PHYSICAL      (unit of data: bits)", LAYER_COLOR[1]))
    print(paint("  " + "-" * 68, "grey"))
    print("  Job: turn bits into signals on the wire / fibre / radio.")
    print(f"    total bits         {len(bits)}")
    print(f"    first 32 bits      {bits[:32]}")
    print(f"    as a signal        {wave}    (high = 1, low = 0)")
    pause()
    return frame


# ----------------------------------------------------------------------------
# PART 2 - the interconnection devices
# ----------------------------------------------------------------------------
def journey(frame, hops):
    banner("PART 2 - THE JOURNEY  (interconnection devices)",
           "Each device only understands up to a certain layer.")
    hops.append(("Sender -> Hub", frame))

    show_device("HUB / REPEATER", 1, "grey", [
        "Does not read frames at all. It just repeats the electrical signal",
        "out of EVERY other port. PC-2 and PC-3 hear it too (and ignore it,",
        "because the destination MAC is not theirs).",
        "Weakness: everyone shares the same medium -> collisions, no privacy."])

    smac, dmac = parse_eth(frame)["src"], parse_eth(frame)["dst"]
    show_device("SWITCH / BRIDGE", 2, "magenta", [
        f"Reads the Ethernet header. Learns:  {smac}  lives on port 1.",
        f"Looks up destination {dmac} in its MAC table.",
        "Not known yet -> floods to all ports. Next time it will send ONLY to",
        "the right port (that is why switches are faster & more private than hubs)."])
    hops.append(("Switch -> Router", frame))

    # Router: strips layer 2, reads layer 3, rewrites layer 2
    eth = parse_eth(frame)
    ip = parse_ip(eth["payload"])
    new_ip = build_ip(ip["src"], ip["dst"], ip["payload"], ttl=ip["ttl"] - 1, ident=ip["ident"])
    frame = build_eth(GATEWAY_MAC, ROUTER_WAN_MAC, new_ip)
    show_device("ROUTER / LAYER-3 SWITCH", 3, "blue", [
        f"1. Receives the frame (dst MAC {eth['dst']} is its own) and STRIPS the Ethernet header.",
        f"2. Reads the destination IP {ip['dst']} and looks it up in the routing table.",
        f"3. Decrements TTL {ip['ttl']} -> {ip['ttl'] - 1} and recomputes the IP checksum.",
        f"4. Builds a NEW Ethernet frame:  {ROUTER_WAN_MAC} -> {GATEWAY_MAC}",
        "KEY IDEA: MAC addresses change at every hop; IP addresses stay the same."])
    hops.append(("Router -> Gateway", frame))

    # Application gateway: reads all the way up to layer 7
    text = to_text(frame)
    first_line = text.splitlines()[0]
    show_device("GATEWAY / PROXY / FIREWALL", "4-7", "red", [
        "Understands the upper layers. It peeled the frame up to the HTTP text:",
        f"    request line:  {first_line}",
        "Policy check: POST to /message is allowed -> forward.",
        "(A real proxy terminates the TCP connection and opens a new one;",
        " here we only show it inspecting the content.)"])
    eth = parse_eth(frame)
    frame = build_eth(RECEIVER_MAC, GATEWAY_MAC, eth["payload"])
    hops.append(("Gateway -> Receiver", frame))
    return frame


# ----------------------------------------------------------------------------
# PART 3 - the receiver unwraps the data
# ----------------------------------------------------------------------------
def receiver(frame):
    banner("PART 3 - THE RECEIVER  (decapsulation, layer 1 up to layer 7)")
    print(paint("\n  LAYER 1: signal -> bits -> bytes.  "
                f"{len(frame) * 8} bits received = {len(frame)} bytes.", LAYER_COLOR[1]))
    pause()

    eth = parse_eth(frame)
    print(paint("\n  LAYER 2:", LAYER_COLOR[2]),
          f"destination MAC {eth['dst']} is mine: "
          f"{'YES' if eth['dst'] == RECEIVER_MAC else 'NO'};  "
          f"FCS check: {'OK' if eth['fcs_ok'] else 'FAILED'}")
    print("           -> strip 14-byte Ethernet header and 4-byte FCS, pass the packet up.")
    pause()

    ip = parse_ip(eth["payload"])
    print(paint("\n  LAYER 3:", LAYER_COLOR[3]),
          f"destination IP {ip['dst']} is mine: "
          f"{'YES' if ip['dst'] == RECEIVER_IP else 'NO'};  "
          f"header checksum: {'OK' if ip['csum_ok'] else 'FAILED'};  TTL left: {ip['ttl']}")
    print("           -> strip 20-byte IP header, pass the segment up.")
    pause()

    tcp = parse_tcp(ip["payload"], ip["src"], ip["dst"])
    print(paint("\n  LAYER 4:", LAYER_COLOR[4]),
          f"destination port {tcp['dport']} -> the web-server process;  "
          f"checksum: {'OK' if tcp['csum_ok'] else 'FAILED'}")
    print(f"           seq={tcp['seq']}  flags={flag_names(tcp['flags'])}  "
          f"-> an ACK for byte {tcp['seq'] + len(tcp['payload'])} goes back to the sender.")
    pause()

    session = tcp["payload"]
    tag, sid, step = struct.unpack("!4sHH", session[:8])
    print(paint("\n  LAYER 5:", LAYER_COLOR[5]),
          f"session tag {tag.decode()} id=0x{sid:04X}, dialog step {step} -> belongs to an open dialog.")
    pause()

    decrypted = xor_bytes(session[8:])
    print(paint("\n  LAYER 6:", LAYER_COLOR[6]),
          f"XOR-decrypt with 0x{XOR_KEY:02X} and decode UTF-8 -> readable text.")
    pause()

    text = decrypted.decode()
    print(paint("\n  LAYER 7: the application finally sees:", LAYER_COLOR[7]))
    for line in text.splitlines():
        print(f"           | {line}")
    print()
    return text.split("\r\n\r\n", 1)[1]


# ----------------------------------------------------------------------------
# Summary tables
# ----------------------------------------------------------------------------
def summary(hops, message_in, message_out):
    banner("SUMMARY - what changed and what stayed the same")
    print(f"\n  {'hop':<22}{'src MAC':<20}{'dst MAC':<20}{'src IP':<14}{'dst IP':<12}TTL")
    print("  " + "-" * 94)
    for label, frame in hops:
        eth = parse_eth(frame)
        ip = parse_ip(eth["payload"])
        print(f"  {label:<22}{eth['src']:<20}{eth['dst']:<20}{ip['src']:<14}{ip['dst']:<12}{ip['ttl']}")
    print("\n  -> MAC addresses change at every router hop; IP addresses never do; TTL drops by 1 per router.")

    print("\n  Interconnection devices at a glance:\n")
    rows = [("Repeater / Hub", "1 Physical", "electrical signal", "regenerates & repeats to all ports"),
            ("Bridge / Switch", "2 Data link", "MAC addresses", "forwards only to the right port"),
            ("Router / L3 switch", "3 Network", "IP addresses", "picks the path between networks"),
            ("Gateway / Proxy / FW", "4-7 Upper", "ports, protocols, content", "translates or filters whole protocols")]
    print(f"  {'device':<22}{'layer':<14}{'looks at':<28}what it does")
    print("  " + "-" * 94)
    for r in rows:
        print(f"  {r[0]:<22}{r[1]:<14}{r[2]:<28}{r[3]}")
    ok = message_in == message_out
    print(f"\n  Message sent:      {message_in!r}")
    print(f"  Message received:  {message_out!r}   -> {'IDENTICAL' if ok else 'DIFFERENT (bug!)'}\n")


def main():
    parser = argparse.ArgumentParser(description="OSI model journey demo")
    parser.add_argument("--message", default="Hello Wareville! This is my first packet.")
    parser.add_argument("--fast", action="store_true", help="no pauses")
    args = parser.parse_args()

    banner("THE OSI JOURNEY", "One message, seven layers, four kinds of network device")
    pause("  [press Enter to start] ")
    hops = []
    frame = sender(args.message)
    frame = journey(frame, hops)
    received = receiver(frame)
    summary(hops, args.message, received)


if __name__ == "__main__":
    main()