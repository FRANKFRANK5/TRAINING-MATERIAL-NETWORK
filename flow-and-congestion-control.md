# Flow Control and Congestion Control in Computer Networks

This is the guide which help us on  how networks keep senders, receivers and the links between them from being overwhelmed.

**Author:** Frank Karani (4PP3X)
**Level:** Beginner to intermediate
**Suggested session length:** 90 to 120 minutes

---

## Table of Contents

1. [Learning Objectives](#1-learning-objectives)
2. [The Big Picture](#2-the-big-picture)
3. [Flow Control](#3-flow-control)
   - [3.1 What and why](#31-what-and-why)
   - [3.2 Stop-and-Wait](#32-stop-and-wait)
   - [3.3 Sliding Window](#33-sliding-window)
   - [3.4 Flow control in TCP](#34-flow-control-in-tcp)
   - [3.5 Credit-based flow control](#35-credit-based-flow-control)
   - [3.6 Rate-based flow control](#36-rate-based-flow-control)
   - [3.7 Link-level flow control](#37-link-level-flow-control)
   - [3.8 Comparison](#38-comparison-of-flow-control-techniques)
   - [3.9 Challenges](#39-challenges)
4. [Congestion Control](#4-congestion-control)
   - [4.1 What and why](#41-what-and-why)
   - [4.2 Congestion collapse](#42-congestion-collapse)
   - [4.3 How a sender detects congestion](#43-how-a-sender-detects-congestion)
   - [4.4 TCP congestion control](#44-tcp-congestion-control)
   - [4.5 Tahoe vs Reno](#45-tahoe-vs-reno)
   - [4.6 Worked example](#46-worked-example)
   - [4.7 AIMD and fairness](#47-aimd-and-fairness)
   - [4.8 Modern algorithms](#48-modern-algorithms)
   - [4.9 Help from routers](#49-help-from-routers)
5. [Flow Control vs Congestion Control](#5-flow-control-vs-congestion-control)
6. [Hands-On Labs](#6-hands-on-labs)
7. [Exercises](#7-exercises)
8. [Quiz](#8-quiz)
9. [Glossary](#9-glossary)
10. [References](#10-references)

---

## 1. Learning Objectives

By the end of this session, we should be able to understand the following:

- Explain what flow control is and why a receiver needs it.
- Describe Stop-and-Wait, Sliding Window, credit-based and rate-based flow control, and compare them.
- Explain how TCP uses the receive window (`rwnd`).
- Explain what congestion is, why it happens and what congestion collapse means.
- Describe slow start, congestion avoidance, fast retransmit and fast recovery.
- Trace how `cwnd` changes over time after a loss event.
- Tell flow control and congestion control apart, and explain how TCP uses both together.

**Prerequisites:** the OSI/TCP-IP layers, the idea of packets and acknowledgments, and basic TCP connection setup.

---

## 2. The Big Picture

Two different things can go wrong when a sender transmits too fast:

1. **The receiver is overwhelmed.** Its buffer fills up faster than the application reads from it. This is solved by **flow control**.
2. **The network is overwhelmed.** A router or link in the middle cannot carry the traffic, and queues overflow. This is solved by **congestion control**.

```mermaid
flowchart LR
    S[Sender] --> A[Router A] --> B[Bottleneck router] --> R[Receiver]
    R -. "rwnd in every ACK (flow control)" .-> S
    B -. "loss or ECN marks (congestion signal)" .-> S
```

A good one-line summary for students:

> Flow control asks, "Can the **receiver** keep up?" Congestion control asks, "Can the **network** keep up?"

Analogies that work well in class:

- **Flow control:** do not talk faster than your listener can take notes.
- **Congestion control:** do not send every car onto the same road at rush hour.

---

## 3. Flow Control

### 3.1 What and why

**Flow control** matches the sender's transmission rate to the receiver's ability to process data. It is an **end-to-end** (or hop-by-hop at the link layer) agreement between two parties.

Without it, a fast sender can fill a slow receiver's buffer. Once the buffer is full, new data is dropped and has to be retransmitted, which wastes bandwidth and slows everything down.

**Example.** A sender can transmit at 100 Mbps, but the receiver's application only drains data at 50 Mbps. The buffer fills, overflows, and packets are lost. Flow control makes the sender slow down before that happens.

**What flow control gives you:**

| Benefit | Explanation |
|---|---|
| No buffer overflow | The sender never sends more than the receiver can hold. |
| Fewer retransmissions | Less data is dropped, so less needs to be resent. |
| Better resource use | Bandwidth is not wasted on data that will be discarded. |
| Works across mismatched devices | A fast server can talk to a slow device safely. |

> **Do not confuse with error control.** Flow control manages *how fast* data is sent. Error control (checksums, ACKs, retransmission) manages *whether* data arrived correctly. The mechanisms often share the same fields, which is why they are easy to mix up.

### 3.2 Stop-and-Wait

The simplest scheme: send **one** frame, then wait for its acknowledgment before sending the next.

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Receiver
    S->>R: Frame 1
    R-->>S: ACK 1
    S->>R: Frame 2
    R-->>S: ACK 2
    S->>R: Frame 3
    R-->>S: ACK 3
```

**Strengths:** very simple, and the receiver can never be overrun.

**Weakness:** the sender sits idle while waiting. On fast or long links the link is mostly empty.

**Utilization formula.** Let `Tt` be the time to transmit one frame and `Tp` the one-way propagation delay. Then:

```
Utilization = Tt / (Tt + 2 * Tp)
```

**Example.** A 1500-byte frame (12,000 bits) on a 10 Mbps link, with a 20 ms one-way delay:

- `Tt = 12,000 / 10,000,000 = 1.2 ms`
- Round trip = `2 * 20 = 40 ms`
- Utilization = `1.2 / (1.2 + 40) = about 2.9%`

So 97% of the link's capacity is wasted. That is the motivation for sliding window.

### 3.3 Sliding Window

Instead of one frame at a time, the sender may have up to **N frames outstanding** (sent but not yet acknowledged). `N` is the window size.

- The **sender window** covers frames that have been sent and not yet acknowledged, plus frames it is still allowed to send.
- The **receiver window** covers the frames the receiver is ready to accept.
- Each ACK **slides** the window forward, allowing new frames to go out.

```mermaid
sequenceDiagram
    participant S as Sender (window = 4)
    participant R as Receiver
    S->>R: Frame 1
    S->>R: Frame 2
    S->>R: Frame 3
    S->>R: Frame 4
    R-->>S: ACK 1
    Note over S: Window slides, Frame 5 now allowed
    S->>R: Frame 5
    R-->>S: ACK 2
    S->>R: Frame 6
```

**How big should the window be?** Large enough to keep the link busy while waiting for the first ACK. This is the **bandwidth-delay product (BDP)**:

```
BDP = bandwidth * round-trip time
```

For the earlier link: `10 Mbps * 40 ms = 400,000 bits`, which is about 33 to 34 frames of 1500 bytes. A window of about 34 frames fills the pipe, compared with 2.9% for Stop-and-Wait.

**Handling loss: two classic strategies**

| | Go-Back-N | Selective Repeat |
|---|---|---|
| On a lost frame | Resend that frame and everything after it | Resend only the lost frame |
| Receiver buffering | None needed for out-of-order frames (they are discarded) | Buffers out-of-order frames |
| Complexity | Lower | Higher |
| Max window with k-bit sequence numbers | 2^k - 1 | 2^(k-1) |

### 3.4 Flow control in TCP

TCP uses a sliding window whose size is **dynamic and chosen by the receiver**.

- Every ACK carries a **receive window (`rwnd`)**: how many more bytes the receiver can buffer.
- The sender keeps `bytes in flight <= rwnd`.
- As the application reads data, buffer space frees up, and the receiver advertises a larger window.

**Worked example.** MSS = 1024 bytes, receiver buffer = 4096 bytes.

| Step | Event | Advertised `rwnd` |
|---|---|---|
| 1 | Connection starts | 4096 |
| 2 | Sender sends 4 segments (4096 bytes); application has not read yet | 0 |
| 3 | Sender must stop and wait | 0 |
| 4 | Application reads 2048 bytes; receiver sends a window update | 2048 |
| 5 | Sender may send 2 more segments | 2048 |

**Zero window.** When `rwnd = 0`, the sender stops. It then sends tiny **window probes** periodically, so that if the window-update packet is lost, the connection does not stall forever.

**Silly window syndrome.** If the receiver advertises tiny windows (for example 1 byte) and the sender sends tiny segments, the connection wastes most of its bandwidth on headers. The fix is for the receiver to avoid advertising small windows, and for the sender to avoid sending small segments, until a worthwhile amount of space is available (Clark's solution, and Nagle's algorithm on the sender side).

**Window scaling.** The TCP window field is 16 bits (max 65,535 bytes), which is too small for fast, long links. The **window scale option** (RFC 7323) multiplies the advertised value, allowing windows up to about 1 GB.

### 3.5 Credit-based flow control

The receiver hands out **credits**, each one meaning "I have buffer space for one more frame".

- The sender may only send as many frames as it holds credits.
- New credits are issued as the receiver frees buffers.
- Because the sender can never exceed the credits, **overflow cannot happen by design**.

This suits environments where loss is unacceptable, for example **Fibre Channel** storage networks. The cost is credit-management overhead and the need for a reliable way to deliver credits.

### 3.6 Rate-based flow control

The receiver (or the network) tells the sender the **maximum rate** it can accept, and the sender paces itself to that rate.

This is useful for **streaming and real-time media**, where a steady rate matters more than per-packet acknowledgment. It needs good coordination between sender and receiver so the rate is neither too high nor needlessly low.

### 3.7 Link-level flow control

Flow control also exists below TCP:

- **XON/XOFF** on serial links: the receiver sends a special "stop" (XOFF) or "go" (XON) character.
- **Ethernet PAUSE frames** (IEEE 802.3x): a switch or NIC can ask its neighbor to stop sending for a short time.

These are simple on/off signals, as opposed to the graded window used by TCP.

### 3.8 Comparison of flow control techniques

| Technique | Advantages | Disadvantages |
|---|---|---|
| Stop-and-Wait | Very simple; receiver always ready | Poor utilization on fast or high-latency links |
| Sliding Window | High throughput; flexible | More complex; needs sequence numbers and buffers |
| Credit-based | Explicit, lossless control | Credit management overhead; needs reliable signalling |
| Rate-based | Smooth, steady flow; good for media | Needs accurate rate agreement between both ends |

### 3.9 Challenges

- **High latency** delays ACKs, which hurts Stop-and-Wait badly and requires larger windows for sliding window.
- **Mismatched speeds** between sender and receiver need adaptive mechanisms.
- **Changing conditions**, such as a receiver that gets busy, mean the allowed rate must be updated constantly.
- **Scale**: managing state for thousands of simultaneous connections is expensive.

---

## 4. Congestion Control

### 4.1 What and why

**Congestion** happens when the traffic offered to a part of the network exceeds what it can carry. Router queues grow, delays rise, and eventually packets are dropped.

**Congestion control** is the set of mechanisms that keeps senders from pushing more data into the network than it can handle.

Unlike flow control, **the sender has to infer** the network's state, because routers do not normally tell it. It also affects **everyone sharing the path**, not just one pair of hosts.

**Typical causes**

- Many senders sharing one bottleneck link.
- A fast link feeding into a slower one (speed mismatch).
- Sudden bursts of traffic filling a router's queue.
- Retransmissions of lost packets adding even more load.

### 4.2 Congestion collapse

If senders keep retransmitting lost packets at full speed, the network fills with duplicate and soon-to-be-dropped packets. The links stay busy, but very little useful data gets through. This is **congestion collapse**.

It happened on the early Internet in 1986, when throughput on some paths dropped by a factor of roughly a thousand. This led Van Jacobson to introduce the congestion control algorithms that TCP still builds on (published 1988).

### 4.3 How a sender detects congestion

| Signal | What it looks like | Severity |
|---|---|---|
| **Timeout** | An ACK does not arrive within the retransmission timeout (RTO) | Severe |
| **3 duplicate ACKs** | The receiver keeps re-acknowledging the same byte, meaning later segments arrived but one is missing | Milder (the network is still delivering something) |
| **Rising RTT** | Queues are building up | Early warning (used by delay-based algorithms such as BBR) |
| **ECN mark** | A router sets a bit in the IP header instead of dropping the packet | Explicit and early |

### 4.4 TCP congestion control

TCP keeps a second window on the sender side, the **congestion window (`cwnd`)**. The sender may have at most this much in flight:

```
bytes in flight <= min(cwnd, rwnd)
```

So `rwnd` protects the receiver (flow control) and `cwnd` protects the network (congestion control).

A rough estimate of throughput is `cwnd / RTT`.

The classic algorithm has three phases. (Examples below count `cwnd` in MSS units.)

#### Phase 1: Slow start

- Start with a small `cwnd` (textbook: 1 MSS; modern stacks commonly start at 10 MSS).
- Each ACK increases `cwnd` by 1 MSS, which **doubles `cwnd` every RTT**.
- Continue until `cwnd` reaches the slow-start threshold **`ssthresh`**, or until a loss occurs.

The name is misleading: it starts small but grows **exponentially**.

#### Phase 2: Congestion avoidance

- Once `cwnd >= ssthresh`, grow **linearly**: about +1 MSS per RTT.
- This is a careful probe for extra capacity.

#### Phase 3: Reacting to loss

| Loss signal | What TCP does |
|---|---|
| **Timeout** | `ssthresh = cwnd / 2`, `cwnd = 1 MSS`, go back to slow start |
| **3 duplicate ACKs** | Fast retransmit the missing segment, `ssthresh = cwnd / 2`, `cwnd = ssthresh`, continue in congestion avoidance (**fast recovery**) |

```mermaid
stateDiagram-v2
    [*] --> SlowStart
    SlowStart --> CongestionAvoidance: cwnd reaches ssthresh
    CongestionAvoidance --> FastRecovery: 3 duplicate ACKs
    FastRecovery --> CongestionAvoidance: new ACK arrives
    CongestionAvoidance --> SlowStart: timeout
    FastRecovery --> SlowStart: timeout
    SlowStart --> SlowStart: timeout
```

### 4.5 Tahoe vs Reno

| | TCP Tahoe | TCP Reno |
|---|---|---|
| Slow start and congestion avoidance | Yes | Yes |
| Fast retransmit | Yes | Yes |
| Fast recovery | No | Yes |
| After 3 duplicate ACKs | `cwnd = 1`, slow start | `cwnd = ssthresh`, linear growth |
| After a timeout | `cwnd = 1`, slow start | `cwnd = 1`, slow start |

**NewReno** improves Reno when several segments are lost from one window, by staying in fast recovery until all of them are repaired.

### 4.6 Worked example

Assume `ssthresh = 8`, `cwnd` starts at 1 MSS, and a loss occurs when `cwnd = 12`. The table shows `cwnd` at the start of each RTT round. (Fast recovery's temporary window inflation is ignored for simplicity.)

| RTT round | Tahoe (loss by 3 dup ACKs) | Reno (loss by 3 dup ACKs) | Phase before loss |
|---|---|---|---|
| 1 | 1 | 1 | Slow start |
| 2 | 2 | 2 | Slow start |
| 3 | 4 | 4 | Slow start |
| 4 | 8 | 8 | Reached `ssthresh` |
| 5 | 9 | 9 | Congestion avoidance |
| 6 | 10 | 10 | Congestion avoidance |
| 7 | 11 | 11 | Congestion avoidance |
| 8 | 12 | 12 | **Loss detected** (`ssthresh` becomes 6) |
| 9 | 1 | 6 | Tahoe restarts; Reno halves |
| 10 | 2 | 7 | |
| 11 | 4 | 8 | |
| 12 | 6 | 9 | Tahoe reaches the new `ssthresh` of 6 |
| 13 | 7 | 10 | |

If the loss had been detected by a **timeout**, both would behave like the Tahoe column.

### 4.7 AIMD and fairness

TCP's rule is **A**dditive **I**ncrease, **M**ultiplicative **D**ecrease:

- No loss: add a little (linear growth).
- Loss: cut `cwnd` sharply (halve it).

This produces the familiar **sawtooth** pattern in `cwnd`. An important property of AIMD is that when several flows share a bottleneck, they tend to **converge to an equal share** of the bandwidth. Flows with more bandwidth lose more in each cut, and flows with less recover at the same additive rate.

### 4.8 Modern algorithms

| Algorithm | Idea | Notes |
|---|---|---|
| **Reno / NewReno** | Classic loss-based AIMD | The baseline that textbooks teach |
| **CUBIC** | Window grows as a cubic function of time since the last loss | The default in Linux for many years; designed for high bandwidth-delay paths |
| **BBR** | Model-based: estimates bottleneck bandwidth and minimum RTT, then paces to match | Developed at Google; does not treat every loss as congestion |
| **Delay-based (for example Vegas)** | Back off when RTT starts rising, before loss | Can lose out against loss-based flows sharing the same link |

**QUIC** (used by HTTP/3) runs over UDP but implements its own flow control and congestion control, using the same ideas.

### 4.9 Help from routers

- **Tail drop:** the default. The queue fills up, then new packets are dropped. Simple, but it signals congestion late.
- **Active Queue Management (AQM):** routers act *before* the queue is full. **RED** drops packets randomly with rising probability as the queue grows. **CoDel** reacts to how long packets have been waiting.
- **ECN (Explicit Congestion Notification):** the router marks a packet instead of dropping it, the receiver echoes the mark back, and the sender slows down. This signals congestion without losing data.

**Bufferbloat** is the opposite problem: oversized buffers hide congestion, so queues (and latency) grow huge before any loss occurs. AQM is the main remedy.

---

## 5. Flow Control vs Congestion Control

| | Flow control | Congestion control |
|---|---|---|
| **Protects** | The receiver | The network |
| **Question answered** | "Can the receiver keep up?" | "Can the network keep up?" |
| **Who decides** | The receiver (advertises `rwnd`) | The sender (infers congestion, adjusts `cwnd`) |
| **Scope** | One sender-receiver pair | All traffic sharing the path |
| **Typical signal** | Window size in ACKs | Loss, delay, ECN marks |
| **Failure it prevents** | Receiver buffer overflow | Router queue overflow, congestion collapse |
| **TCP variable** | `rwnd` | `cwnd` |

In TCP they work together: the sender's effective window is `min(cwnd, rwnd)`. Either one can be the limiting factor at any moment.

---

## 6. Hands-On Labs

> Run labs only on machines and networks you own or are authorized to test.

### Lab 1: See which congestion control algorithm your Linux system uses

```bash
sysctl net.ipv4.tcp_congestion_control
sysctl net.ipv4.tcp_available_congestion_control
```

### Lab 2: Watch TCP internals on a live connection

```bash
ss -ti
```

Look for fields such as `cwnd`, `ssthresh`, `rtt` and `retrans` on active connections.

### Lab 3: Measure throughput and create congestion

On one machine run a server, and on another run a client:

```bash
iperf3 -s
iperf3 -c <server-ip> -t 30
```

Then add artificial delay and loss on the client's network interface (replace `eth0` with your interface name):

```bash
sudo tc qdisc add dev eth0 root netem delay 50ms loss 1%
iperf3 -c <server-ip> -t 30
sudo tc qdisc del dev eth0 root
```

Compare the throughput before and after, and discuss why a small amount of loss reduces throughput so much.

### Lab 4: Observe flow and congestion control in Wireshark

Capture the iperf3 transfer and try these display filters:

| Filter | What it shows |
|---|---|
| `tcp.analysis.zero_window` | The receiver advertised a zero window |
| `tcp.analysis.window_full` | The sender filled the receiver's advertised window |
| `tcp.analysis.window_update` | The receiver reopened its window |
| `tcp.analysis.retransmission` | Retransmitted segments |
| `tcp.analysis.fast_retransmission` | Fast retransmits (after duplicate ACKs) |
| `tcp.analysis.duplicate_ack` | Duplicate ACKs |

For a visual `cwnd`-like picture, use **Statistics > TCP Stream Graphs > Time Sequence (tcptrace)**.

---

## 7. Exercises

Try each one before opening the answer.

**Exercise 1.** A 1500-byte frame is sent on a 10 Mbps link with a 20 ms one-way delay using Stop-and-Wait. What is the link utilization?

<details>
<summary>Answer</summary>

`Tt = 12,000 bits / 10 Mbps = 1.2 ms`. Utilization = `1.2 / (1.2 + 40) = about 2.9%`.
</details>

**Exercise 2.** For the same link, roughly how many frames must be in flight to keep the link busy?

<details>
<summary>Answer</summary>

BDP = `10 Mbps * 40 ms = 400,000 bits`, which is about 33 to 34 frames of 12,000 bits. A window of about 34 frames is needed.
</details>

**Exercise 3.** A receiver has an 8 KB buffer and its application is not reading any data. The sender sends 8 KB. What `rwnd` does the receiver advertise, and what must the sender do?

<details>
<summary>Answer</summary>

`rwnd = 0`. The sender must stop sending new data and send periodic window probes until the receiver advertises a non-zero window.
</details>

**Exercise 4.** A TCP connection starts with `cwnd = 1`, `ssthresh = 16`, and `cwnd` grows to 20 before a timeout. List `cwnd` per RTT before the timeout, then give `ssthresh` and `cwnd` after it.

<details>
<summary>Answer</summary>

Before the timeout: 1, 2, 4, 8, 16, 17, 18, 19, 20. After the timeout: `ssthresh = 20 / 2 = 10`, `cwnd = 1`. Slow start then runs 1, 2, 4, 8, 10 (capped at `ssthresh`), followed by linear growth: 11, 12, and so on.
</details>

**Exercise 5.** Same situation as Exercise 4, but the loss is detected by 3 duplicate ACKs under Reno. What happens?

<details>
<summary>Answer</summary>

`ssthresh = 10` and `cwnd = 10` (no restart from 1). The connection continues in congestion avoidance: 11, 12, and so on.
</details>

**Exercise 6.** Why can flow control alone not prevent congestion?

<details>
<summary>Answer</summary>

Flow control only looks at the receiver's buffer. A receiver with plenty of space says "send more" even while a router in the middle is dropping packets. Only the sender, reacting to signals from the network, can reduce the load on those routers.
</details>

**Exercise 7 (discussion).** Why does slow start begin with a small window instead of using the full window right away? Why is a timeout treated as worse than 3 duplicate ACKs?

<details>
<summary>Answer</summary>

The sender does not know the network's capacity at the start, so it probes cautiously and ramps up quickly (exponentially) instead of risking a burst that causes loss. Duplicate ACKs prove that later segments still got through, so the network is only mildly congested. A timeout means nothing is getting through, which signals severe congestion and justifies a much sharper reaction.
</details>

---

## 8. Quiz

1. Which window does the **receiver** control in TCP?
   a) `cwnd` b) `rwnd` c) `ssthresh` d) MSS
2. What does slow start do to `cwnd` each RTT?
   a) Adds 1 MSS b) Halves it c) Doubles it d) Sets it to `ssthresh`
3. After a timeout, classic TCP sets `cwnd` to:
   a) `ssthresh` b) `cwnd / 2` c) 1 MSS d) `rwnd`
4. Which statement about Go-Back-N is true?
   a) It resends only the lost frame b) It resends the lost frame and all frames after it c) It needs no sequence numbers d) It requires a window of size 1
5. What is ECN used for?
   a) Encrypting congestion data b) Letting routers signal congestion without dropping packets c) Measuring RTT d) Setting the window scale
6. Which pair is correct?
   a) Flow control protects the network; congestion control protects the receiver
   b) Flow control protects the receiver; congestion control protects the network
   c) Both protect only the receiver
   d) Both protect only the network

<details>
<summary>Answers</summary>

1. b
2. c
3. c
4. b
5. b
6. b
</details>

---

## 9. Glossary

| Term | Meaning |
|---|---|
| **ACK** | Acknowledgment sent by the receiver to confirm received data |
| **AIMD** | Additive Increase, Multiplicative Decrease: TCP's growth and backoff rule |
| **AQM** | Active Queue Management: routers act before queues are full |
| **BDP** | Bandwidth-delay product: bandwidth times RTT, the amount of data needed in flight to fill a link |
| **Congestion window (`cwnd`)** | Sender-side limit on data in flight, set by congestion control |
| **ECN** | Explicit Congestion Notification: routers mark packets instead of dropping them |
| **Fast recovery** | Reno's response to 3 duplicate ACKs: halve `cwnd` instead of restarting |
| **Fast retransmit** | Resending a segment after 3 duplicate ACKs without waiting for a timeout |
| **MSS** | Maximum Segment Size: the largest TCP payload per segment |
| **Receive window (`rwnd`)** | Receiver-advertised free buffer space, set by flow control |
| **RTO** | Retransmission timeout |
| **RTT** | Round-trip time |
| **Slow start** | Phase where `cwnd` grows exponentially from a small start |
| **`ssthresh`** | Slow-start threshold: where growth switches from exponential to linear |
| **Window scaling** | TCP option that allows windows larger than 65,535 bytes |

---

## 10. References

- RFC 9293, *Transmission Control Protocol (TCP)*
- RFC 5681, *TCP Congestion Control*
- RFC 3168, *The Addition of Explicit Congestion Notification (ECN) to IP*
- RFC 7323, *TCP Extensions for High Performance* (window scaling)
- RFC 6928, *Increasing TCP's Initial Window*
- RFC 8312, *CUBIC for Fast Long-Distance Networks*
- V. Jacobson, *Congestion Avoidance and Control*, ACM SIGCOMM, 1988
- N. Cardwell et al., *BBR: Congestion-Based Congestion Control*, ACM Queue, 2016
- Kurose and Ross, *Computer Networking: A Top-Down Approach* (chapter on the transport layer)

---

*Feedback and corrections are welcome. Open an issue or a pull request.*
