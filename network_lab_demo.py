#!/usr/bin/env python3
"""
IAA Computer Networks & Cybersecurity Practical Lab
Author: Frank Karani
Topics:
  1. OSI 7-Layer Encapsulation & De-encapsulation
  2. Network Buffer Overflow (Sender faster than Receiver)
  3. Flow Control (Sliding Window Protocol)
  4. Congestion Control (Slow Start & Multiplicative Decrease)
  5. Real TCP 3-Way Handshake (Live Localhost Socket)
"""
import time
import socket
import threading
import hashlib
import hmac
import os
import struct
import zlib

# Terminal color codes
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


# ---------------------------------------------------------------------------
# Helpers for demo 1 (real encryption, real checksums, real headers)
# ---------------------------------------------------------------------------
def _stream_xor(data, key, nonce):
    """Teaching cipher: XOR the data with a SHA-256 keystream (key + nonce + counter).
    The same function encrypts and decrypts. Real systems use AES inside TLS."""
    out = bytearray()
    for i in range(0, len(data), 32):
        block = hashlib.sha256(key + nonce + struct.pack("!I", i // 32)).digest()
        out.extend(b ^ k for b, k in zip(data[i:i + 32], block))
    return bytes(out)


def _inet_checksum(data):
    """The 16-bit checksum used by IP and TCP."""
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def demo_1_osi_model():
    print(f"\n{BOLD}{CYAN}=== 1. OSI 7-LAYER MODEL: ENCAPSULATION & DE-ENCAPSULATION ==={RESET}")
    msg = input("Enter a short message to send (e.g., 'Hello IAA'): ") or "Hello IAA"
    tamper = input("Simulate noise/attacker flipping one bit on the wire? (y/N): ").strip().lower() == "y"

    key = b"IAA-2026-secret"                      # shared secret known to sender and receiver only
    src_ip, dst_ip = "192.168.1.10", "10.0.0.5"
    src_mac, dst_mac = bytes.fromhex("AABBCC000001"), bytes.fromhex("DDEEFF000001")
    ip_fmt, tcp_fmt = "!BBHHHBBH4s4s", "!HHIIBBHHH"

    # ---------------- SENDER: build every layer for real ----------------
    # Layer 7 - application data: an HTTP request carrying the message
    http = f"POST /message HTTP/1.1\r\nHost: iaa.local\r\n\r\n{msg}".encode("utf-8")

    # Layer 6 - presentation: UTF-8 encode, ENCRYPT, and sign (HMAC) so tampering is detected
    nonce = os.urandom(8)                         # new random value each time -> different ciphertext
    cipher = _stream_xor(http, key, nonce)
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:8]
    presentation = nonce + cipher + tag

    # Layer 5 - session: tag with a session id and dialog step
    session = struct.pack("!4sHH", b"SESS", 9042, 1) + presentation

    # Layer 4 - transport: real TCP header with a real checksum
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, 20 + len(session))
    tcp0 = struct.pack(tcp_fmt, 50432, 80, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    tcp_sum = _inet_checksum(pseudo + tcp0 + session)
    segment = struct.pack(tcp_fmt, 50432, 80, 1, 0, 5 << 4, 0x18, 65535, tcp_sum, 0) + session

    # Layer 3 - network: real IPv4 header with a real header checksum
    ip_args = (0x45, 0, 20 + len(segment), 0x1C46, 0x4000, 64, 6)
    ip0 = struct.pack(ip_fmt, *ip_args, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_sum = _inet_checksum(ip0)
    packet = struct.pack(ip_fmt, *ip_args, ip_sum, socket.inet_aton(src_ip), socket.inet_aton(dst_ip)) + segment

    # Layer 2 - data link: Ethernet header + frame check sequence (CRC-32)
    body = dst_mac + src_mac + struct.pack("!H", 0x0800) + packet
    fcs = zlib.crc32(body)
    frame = body + struct.pack("<I", fcs)

    # Layer 1 - physical: the frame as bits
    bits = "".join(f"{b:08b}" for b in frame)

    layers = [
        ("Layer 7 - Application", f"HTTP request ({len(http)} bytes), body = '{msg}'"),
        ("Layer 6 - Presentation", f"ENCRYPTED+SIGNED: nonce={nonce.hex()} data={cipher.hex()[:28]}... tag={tag.hex()} ({len(presentation)} bytes)"),
        ("Layer 5 - Session", f"[SESS id=9042 step=1] + encrypted data = {len(session)} bytes"),
        ("Layer 4 - Transport", f"[TCP 50432 -> 80, SEQ=1, PSH+ACK, checksum=0x{tcp_sum:04x}] + data = {len(segment)} bytes"),
        ("Layer 3 - Network", f"[IP {src_ip} -> {dst_ip}, TTL=64, checksum=0x{ip_sum:04x}] + segment = {len(packet)} bytes"),
        ("Layer 2 - Data Link", f"[MAC AA:BB:CC:00:00:01 -> DD:EE:FF:00:00:01] + packet + [FCS=0x{fcs:08x}] = {len(frame)} bytes"),
        ("Layer 1 - Physical", f"{bits[:40]}... ({len(bits)} bits as signals)"),
    ]

    print(f"\n{YELLOW}[SENDER] Data moving down the stack (Encapsulation):{RESET}")
    for layer, data in layers:
        time.sleep(0.5)
        print(f"  ↓ {BOLD}{layer:<23}{RESET} -> {data}")

    print(f"\n{RED}[EAVESDROPPER ON THE WIRE] sees only unreadable bytes: {cipher.hex()[:56]}...{RESET}")
    if tamper:
        pos = (len(frame) // 2) * 8 + 3
        bits = bits[:pos] + ("1" if bits[pos] == "0" else "0") + bits[pos + 1:]
        print(f"{RED}[WIRE NOISE] One bit was flipped in transit (bit #{pos})!{RESET}")
    print(f"{GREEN}[NETWORK WIRE] ---> Traveling across cable/Wi-Fi ---> [RECEIVER]{RESET}\n")
    time.sleep(1)

    # ---------------- RECEIVER: really parse and verify every layer ----------------
    print(f"{YELLOW}[RECEIVER] Data moving up the stack (De-encapsulation - stripping headers):{RESET}")

    def step(layer, text):
        time.sleep(0.5)
        print(f"  ↑ {BOLD}{layer:<23}{RESET} -> {text}")

    rx = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    step("Layer 1 - Physical", f"signals -> {len(bits)} bits -> {len(rx)} bytes")

    rx_body, rx_fcs = rx[:-4], rx[-4:]
    if struct.pack("<I", zlib.crc32(rx_body)) != rx_fcs:
        step("Layer 2 - Data Link", f"{RED}FCS check FAILED -> corrupted frame, DROPPED. Nothing goes up the stack.{RESET}")
        print(f"\n{RED}[FAILED] The receiver never got the message (the sender would have to retransmit).{RESET}\n")
        return
    rx_packet = rx_body[14:]
    step("Layer 2 - Data Link", f"FCS OK, dst MAC matches -> removed 14-byte header + 4-byte FCS = {len(rx_packet)} bytes")

    ip_hdr = rx_packet[:20]
    ip_ok = _inet_checksum(ip_hdr) == 0
    rx_dst = socket.inet_ntoa(ip_hdr[16:20])
    rx_segment = rx_packet[20:]
    step("Layer 3 - Network", f"header checksum {'OK' if ip_ok else 'BAD'}, dst IP {rx_dst} is mine, TTL={ip_hdr[8]} -> removed 20-byte IP header")

    rx_pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, len(rx_segment))
    tcp_ok = _inet_checksum(rx_pseudo + rx_segment) == 0
    rx_session = rx_segment[20:]
    step("Layer 4 - Transport", f"checksum {'OK' if tcp_ok else 'BAD'}, port 80 -> web app -> removed 20-byte TCP header")

    tag_name, sess_id, sess_step = struct.unpack("!4sHH", rx_session[:8])
    rx_pres = rx_session[8:]
    step("Layer 5 - Session", f"{tag_name.decode()} id={sess_id} step={sess_step} -> removed 8-byte session header")

    rx_nonce, rx_cipher, rx_tag = rx_pres[:8], rx_pres[8:-8], rx_pres[-8:]
    good = hmac.compare_digest(hmac.new(key, rx_nonce + rx_cipher, hashlib.sha256).digest()[:8], rx_tag)
    if not good:
        step("Layer 6 - Presentation", f"{RED}signature check FAILED -> message was altered, rejected.{RESET}")
        return
    rx_http = _stream_xor(rx_cipher, key, rx_nonce)
    step("Layer 6 - Presentation", f"signature OK -> DECRYPTED {len(rx_cipher)} bytes with the shared key")

    rx_msg = rx_http.decode("utf-8").split("\r\n\r\n", 1)[1]
    step("Layer 7 - Application", f"HTTP request, body = '{rx_msg}'")
    print(f"\n{GREEN}[SUCCESS] Receiver extracted original payload: '{rx_msg}'{RESET}\n")


def demo_2_buffer_overflow():
    print(f"\n{BOLD}{CYAN}=== 2. BUFFER OVERFLOW SIMULATION (NO FLOW CONTROL) ==={RESET}")
    print("Sender transmits at 100 Mbps (every 0.25s), Receiver processes at 50 Mbps (every 0.5s)...\n")
    buffer_capacity = 4
    receiver_buffer = []
    dropped = 0

    for pkt in range(1, 11):
        time.sleep(0.25)
        # Receiver processes 1 packet for every 2 packets sent
        if pkt % 2 == 0 and receiver_buffer:
            processed = receiver_buffer.pop(0)
            print(f"  {CYAN}[RECEIVER]{RESET} Finished processing Packet #{processed} (Free slots: {buffer_capacity - len(receiver_buffer)})")

        if len(receiver_buffer) < buffer_capacity:
            receiver_buffer.append(pkt)
            print(f"  {GREEN}[SENDER -> BUFFER]{RESET} Packet #{pkt} stored in Buffer: {receiver_buffer}")
        else:
            dropped += 1
            print(f"  {RED}[BUFFER OVERFLOW!]{RESET} Buffer full {receiver_buffer}! Packet #{pkt} DROPPED!")

    print(f"\n{RED}RESULT: {dropped} packets were lost due to the absence of Flow Control!{RESET}\n")


def demo_3_flow_control():
    print(f"\n{BOLD}{CYAN}=== 3. FLOW CONTROL: SLIDING WINDOW PROTOCOL ==={RESET}")
    total_packets = 8
    window_size = 3
    base = 1

    print(f"Receiver advertises Receive Window (rwnd) = {window_size} packets.\n")
    while base <= total_packets:
        end = min(base + window_size - 1, total_packets)
        window = list(range(base, end + 1))
        print(f"  {GREEN}[SENDER]{RESET} Sending Window {window} in a burst...")
        time.sleep(0.8)

        for pkt in window:
            print(f"    {CYAN}[RECEIVER]{RESET} Received Packet #{pkt} -> Sending ACK #{pkt}")
            time.sleep(0.3)

        base = end + 1
        if base <= total_packets:
            print(f"  {YELLOW}[SLIDING WINDOW]{RESET} Window slides forward! Ready for next batch.\n")
    print(f"\n{GREEN}[SUCCESS] All {total_packets} packets delivered safely with zero packet loss!{RESET}\n")


def demo_4_congestion_control():
    print(f"\n{BOLD}{CYAN}=== 4. CONGESTION CONTROL (TCP AIMD: SLOW START & PACKET LOSS) ==={RESET}")
    cwnd = 1          # Congestion Window starts at 1 MSS
    ssthresh = 8      # Slow Start Threshold

    for rtt in range(1, 11):
        bar = "█" * cwnd
        mode = "SLOW START (Exponential)" if cwnd < ssthresh else "CONGESTION AVOIDANCE (Linear)"
        print(f"  Round {rtt:2d} | cwnd = {cwnd:2d} | {CYAN}{bar:<16}{RESET} | {mode}")
        time.sleep(0.5)

        # Simulate network congestion when cwnd reaches 10
        if cwnd >= 10:
            print(f"  {RED}[CONGESTION DETECTED!]{RESET} Network router queue full (Packet Loss)!")
            ssthresh = max(2, cwnd // 2)
            cwnd = 1  # Reset to 1 (TCP Tahoe behavior)
            print(f"  {YELLOW}[RECOVERY]{RESET} New ssthresh = {ssthresh}, cwnd reset to {cwnd}!\n")
            time.sleep(0.8)
        elif cwnd < ssthresh:
            cwnd *= 2  # Exponential growth (1 -> 2 -> 4 -> 8)
        else:
            cwnd += 1  # Linear growth (8 -> 9 -> 10)
    print()


def demo_5_real_handshake():
    print(f"\n{BOLD}{CYAN}=== 5. REAL TCP 3-WAY HANDSHAKE (LIVE SOCKET CONNECTION) ==={RESET}")
    HOST = "127.0.0.1"
    PORT = 55555
    server_ready = threading.Event()

    def run_server():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((HOST, PORT))
            srv.listen(1)
            print(f"  {CYAN}[SERVER]{RESET} Listening (LISTEN) on {HOST}:{PORT}...")
            server_ready.set()
            conn, addr = srv.accept()
            with conn:
                print(f"  {CYAN}[SERVER]{RESET} Received SYN from {addr} -> Sending {BOLD}[SYN-ACK]{RESET}")
                data = conn.recv(1024)
                print(f"  {CYAN}[SERVER]{RESET} Received ACK + Live Payload: '{data.decode()}'")
                conn.sendall(b"ACK: Message received by Server!")

    t = threading.Thread(target=run_server, daemon=True)
    t.start()
    server_ready.wait()
    time.sleep(0.5)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as cli:
        print(f"  {GREEN}[CLIENT]{RESET} Sending {BOLD}[SYN]{RESET} to {HOST}:{PORT}...")
        time.sleep(0.5)
        cli.connect((HOST, PORT))
        print(f"  {GREEN}[CLIENT]{RESET} Received SYN-ACK -> Sending {BOLD}[ACK]{RESET} (Connection Established!)")
        time.sleep(0.5)
        cli.sendall(b"Hello from IAA Cybersecurity Class!")
        reply = cli.recv(1024)
        print(f"  {GREEN}[CLIENT]{RESET} Response from Server: '{reply.decode()}'\n")


def main():
    while True:
        print(f"{BOLD}====================================================={RESET}")
        print(f"{BOLD}   IAA NETWORKING PRACTICAL LAB — BY FRANK KARANI{RESET}")
        print(f"{BOLD}====================================================={RESET}")
        print("  1. OSI 7-Layer Model (Encapsulation & De-encapsulation)")
        print("  2. Buffer Overflow (Why we need Flow Control)")
        print("  3. Flow Control (Sliding Window in Action)")
        print("  4. Congestion Control (Slow Start & Traffic Jam)")
        print("  5. Real TCP 3-Way Handshake (Live Python Sockets)")
        print("  0. Exit")
        choice = input("\nSelect demo number (0-5): ").strip()

        if choice == "1":
            demo_1_osi_model()
        elif choice == "2":
            demo_2_buffer_overflow()
        elif choice == "3":
            demo_3_flow_control()
        elif choice == "4":
            demo_4_congestion_control()
        elif choice == "5":
            demo_5_real_handshake()
        elif choice == "0":
            print("Best of luck with the session!")
            break
        else:
            print(f"{RED}Please enter a valid option between 0 and 5.{RESET}\n")


if __name__ == "__main__":
    main()