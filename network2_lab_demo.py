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

# Terminal color codes
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def demo_1_osi_model():
    print(f"\n{BOLD}{CYAN}=== 1. OSI 7-LAYER MODEL: ENCAPSULATION & DE-ENCAPSULATION ==={RESET}")
    msg = input("Enter a short message to send (e.g., 'Hello IAA'): ") or "Hello IAA"

    layers = [
        ("Layer 7 - Application", f"HTTP/DATA: '{msg}'"),
        ("Layer 6 - Presentation", f"[Encrypted/UTF-8] + ({msg})"),
        ("Layer 5 - Session", "[Session_ID: 9042] + Data"),
        ("Layer 4 - Transport", "[TCP Header: SrcPort=50432, DstPort=80, SEQ=1] + Segment"),
        ("Layer 3 - Network", "[IP Header: SrcIP=192.168.1.10, DstIP=10.0.0.5] + Packet"),
        ("Layer 2 - Data Link", "[MAC Header: AA:BB:CC -> DD:EE:FF] + Frame + [FCS Trailer]"),
        ("Layer 1 - Physical", "01001000 01100101 01101100 01101100 01101111 (Signals on Wire)")
    ]

    print(f"\n{YELLOW}[SENDER] Data moving down the stack (Encapsulation):{RESET}")
    for layer, data in layers:
        time.sleep(0.5)
        print(f"  ↓ {BOLD}{layer:<23}{RESET} -> {data}")

    print(f"\n{GREEN}[NETWORK WIRE] ---> Traveling across cable/Wi-Fi ---> [RECEIVER]{RESET}\n")
    time.sleep(1)

    print(f"{YELLOW}[RECEIVER] Data moving up the stack (De-encapsulation - stripping headers):{RESET}")
    for layer, data in reversed(layers):
        time.sleep(0.5)
        print(f"  ↑ {BOLD}{layer:<23}{RESET} -> {data}")
    print(f"\n{GREEN}[SUCCESS] Receiver extracted original payload: '{msg}'{RESET}\n")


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
