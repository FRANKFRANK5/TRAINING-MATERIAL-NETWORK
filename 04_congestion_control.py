#!/usr/bin/env python3
"""
04_congestion_control.py
------------------------
How TCP congestion control works, round by round (one round = one RTT).

  PART 1 - One sender, a bottleneck link: slow start, congestion avoidance, loss.
           TCP Tahoe vs TCP Reno drawn as ASCII charts (the famous SAWTOOTH).
  PART 2 - Two senders share the link (one greedy, one polite). AIMD makes them
           converge to a FAIR share without anyone coordinating.
  PART 3 - What if nobody backs off? Senders ignore losses and the network collapses.

Model (kept simple on purpose):
  * the network can carry `capacity` packets per round (bottleneck + its queue)
  * if the senders put in more than that, packets are lost
  * cwnd is counted in packets (1 packet = 1 MSS)

Run:   python3 04_congestion_control.py
       python3 04_congestion_control.py --capacity 50 --rounds 70 --timeout-round 40
"""
import argparse

from labutil import banner, pause, paint


# ----------------------------------------------------------------------------
# ASCII chart helper
# ----------------------------------------------------------------------------
def plot(series, rounds, ymax, capacity=None, height=16, title=""):
    """series: {label: (marker, [values])}. Draws one column per round."""
    if title:
        print(f"\n  {title}")
    rows = []
    for row in range(height, -1, -1):
        level = ymax * row / height
        cells = []
        for r in range(rounds):
            ch = " "
            if capacity is not None and abs(level - capacity) <= ymax / (2 * height):
                ch = "-"
            for _label, (marker, values) in series.items():
                if r < len(values) and abs(values[r] - level) <= ymax / (2 * height):
                    ch = marker
            cells.append(ch)
        rows.append(f"  {level:6.0f} |{''.join(cells)}")
    print("\n".join(rows))
    print("         +" + "-" * rounds)
    print("          round ->")
    legend = "   ".join(f"{m} = {label}" for label, (m, _v) in series.items())
    if capacity is not None:
        legend += f"   - = link capacity ({capacity})"
    print(f"          {legend}")


# ----------------------------------------------------------------------------
# PART 1 - Tahoe vs Reno
# ----------------------------------------------------------------------------
def simulate(algo, capacity, rounds, init_ssthresh, timeout_round):
    cwnd, ssthresh = 1, init_ssthresh
    history, events = [], []
    for rnd in range(1, rounds + 1):
        history.append(cwnd)
        natural_loss = cwnd > capacity
        forced_timeout = rnd == timeout_round
        if natural_loss or forced_timeout:
            ssthresh = max(cwnd // 2, 2)
            if forced_timeout:
                events.append((rnd, f"TIMEOUT at cwnd={cwnd}: ssthresh={ssthresh}, cwnd -> 1 (slow start again)"))
                cwnd = 1
            elif algo == "tahoe":
                events.append((rnd, f"3 dup ACKs at cwnd={cwnd}: ssthresh={ssthresh}, cwnd -> 1 (slow start again)"))
                cwnd = 1
            else:
                events.append((rnd, f"3 dup ACKs at cwnd={cwnd}: ssthresh={ssthresh}, cwnd -> {ssthresh} (fast recovery)"))
                cwnd = ssthresh
        elif cwnd < ssthresh:
            cwnd = min(cwnd * 2, ssthresh)          # slow start: double each RTT
        else:
            cwnd += 1                                # congestion avoidance: +1 per RTT
    return history, events


def part1(capacity, rounds, init_ssthresh, timeout_round):
    banner("PART 1 - SLOW START, CONGESTION AVOIDANCE AND LOSS",
           f"link capacity = {capacity} packets/round | initial ssthresh = {init_ssthresh}")
    print("""
  The rules (per round trip):
    SLOW START            cwnd < ssthresh : cwnd doubles (1, 2, 4, 8, ...)  <- exponential
    CONGESTION AVOIDANCE  cwnd >= ssthresh: cwnd grows by 1                 <- linear
    LOSS by 3 dup ACKs    ssthresh = cwnd/2 ; Tahoe: cwnd = 1 | Reno: cwnd = ssthresh
    LOSS by TIMEOUT       ssthresh = cwnd/2 ; cwnd = 1 (both)
""")
    pause()
    runs = {algo: simulate(algo, capacity, rounds, init_ssthresh, timeout_round)
            for algo in ("tahoe", "reno")}
    ymax = max(int(capacity * 1.4), max(max(h) for h, _e in runs.values()))
    results = {}
    for algo, (hist, events) in runs.items():
        results[algo] = hist
        title = f"TCP {algo.upper()}  - cwnd over time"
        plot({algo: ("*", hist)}, rounds, ymax, capacity=capacity, title=title)
        print("\n  Events:")
        for rnd, text in events:
            print(paint(f"    round {rnd:>3}: {text}", "yellow"))
        pause()

    avg_t = sum(results["tahoe"]) / rounds
    avg_r = sum(results["reno"]) / rounds
    print(f"\n  Average cwnd:  Tahoe {avg_t:.1f}   Reno {avg_r:.1f}   (higher = more throughput)")
    print(paint("  Reno stays near the capacity because fast recovery avoids restarting from 1.", "green"))
    print("  Both draw the SAWTOOTH: probe upward slowly, crash down on loss, repeat.")
    pause()


# ----------------------------------------------------------------------------
# PART 2 - fairness with AIMD
# ----------------------------------------------------------------------------
def part2(capacity, rounds, start_a, start_b):
    banner("PART 2 - TWO SENDERS, ONE LINK: AIMD CONVERGES TO FAIRNESS",
           f"capacity = {capacity} | sender A starts at {start_a} (greedy) | sender B starts at {start_b} (new)")
    print("""
  Rule for both: no loss -> add 1 each round (Additive Increase).
                 loss    -> cut cwnd in HALF (Multiplicative Decrease).
  Nobody talks to anybody. Watch the gap between A and B.
""")
    pause()
    a, b = float(start_a), float(start_b)
    hist_a, hist_b, gaps = [], [], []
    for rnd in range(1, rounds + 1):
        hist_a.append(a)
        hist_b.append(b)
        if a + b > capacity:
            gaps.append((rnd, a, b))
            a, b = a / 2, b / 2
        else:
            a, b = a + 1, b + 1
    plot({"A": ("A", hist_a), "B": ("B", hist_b)}, rounds, capacity, capacity=capacity,
         title="cwnd of A and B (their SUM must stay under the capacity line)")
    print("\n  Gap |A - B| at each loss event:")
    for rnd, x, y in gaps:
        print(f"    round {rnd:>3}: A={x:5.1f}  B={y:5.1f}   gap = {abs(x - y):5.1f}")
    print(paint("\n  Every halving also halves the gap, while additive increase keeps it unchanged.", "green"))
    print("  So the gap shrinks towards zero: both senders end up with an equal share.")
    print("  (That is why AIMD, and not 'add 1 / subtract 1', was chosen.)")
    pause()


# ----------------------------------------------------------------------------
# PART 3 - no congestion control
# ----------------------------------------------------------------------------
def part3(capacity, senders, rounds):
    banner("PART 3 - WHAT IF NOBODY BACKS OFF?  (congestion collapse)",
           f"{senders} senders, link capacity {capacity} packets/round, nobody reduces speed after loss")
    print("""
  Each sender tries to send `offered` NEW packets per round and ALSO retransmits every
  packet that was lost. The link delivers `capacity` packets, but a growing share of
  them are duplicates / old retransmissions, so little NEW data gets through.
  (This is a TOY model: the exact numbers are illustrative, the trend is the lesson.)
""")
    pause()
    offered = capacity // senders + 4            # slightly too much in total
    backlog = 0.0
    print(f"  {'round':<7}{'offered load':<16}{'delivered':<12}{'useful (new data)':<20}{'lost / waiting'}")
    print("  " + "-" * 70)
    for rnd in range(1, rounds + 1):
        load = offered * senders + backlog       # new packets + retransmissions
        delivered = min(capacity, load)
        backlog = load - delivered
        # Share of delivered packets that are fresh data: shrinks as retransmissions pile up.
        fresh_share = (offered * senders) / load
        useful = delivered * fresh_share * (1 - min(0.9, backlog / (10 * capacity)))
        line = f"  {rnd:<7}{load:<16.0f}{delivered:<12.0f}{useful:<20.1f}{backlog:.0f}"
        print(paint(line, "red") if useful < 0.6 * capacity else line)
    print(paint("\n  The link is 100% busy but useful throughput keeps falling: that is congestion collapse.", "red"))
    print("  It happened on the real Internet in 1986. TCP congestion control (Van Jacobson, 1988) was the cure.")
    pause()


def main():
    parser = argparse.ArgumentParser(description="Congestion control demo")
    parser.add_argument("--capacity", type=int, default=40, help="link capacity in packets/round")
    parser.add_argument("--rounds", type=int, default=60)
    parser.add_argument("--ssthresh", type=int, default=64, help="initial slow-start threshold")
    parser.add_argument("--timeout-round", type=int, default=45, help="inject a timeout at this round (0 = none)")
    parser.add_argument("--part", choices=["1", "2", "3", "all"], default="all")
    parser.add_argument("--fast", action="store_true", help="no pauses")
    args = parser.parse_args()

    if args.part in ("1", "all"):
        part1(args.capacity, args.rounds, args.ssthresh, args.timeout_round)
    if args.part in ("2", "all"):
        part2(args.capacity, 70, start_a=int(args.capacity * 0.75), start_b=2)
    if args.part in ("3", "all"):
        part3(args.capacity, senders=4, rounds=12)


if __name__ == "__main__":
    main()