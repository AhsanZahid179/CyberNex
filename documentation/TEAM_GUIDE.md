# CYBERNEX team guide

Read this once and you can explain the project. For what to click, use `DEMO_SCRIPT.md`.

## In one sentence

CYBERNEX is a network that notices an attack on a website and blocks the attacker by itself, in about 4 seconds.

## The idea

Think of a guard at a building with many doors. The guard counts how often each person comes in. When one person comes
in far too often, the guard locks the door that person uses. Everyone else keeps walking in as normal.

| In the story | In the project |
|---|---|
| The building | Rydex, our car-rental website |
| The doors | Two network switches (Open vSwitch) |
| The guard | The security engine, written in Python |
| The guard's radio to the doors | The SDN controller (OS-Ken), which speaks OpenFlow to the switches |
| The rule the guard follows | The policy: more than 50 requests per second for 3 seconds means block |
| The guard's logbook | Incidents, Analytics and the audit log |

## The five steps on the screen

1. **Attack.** One machine floods Rydex with fake requests.
2. **Detected.** Its request rate is over the limit. This takes 1 to 2 seconds.
3. **Decided.** It stayed over the limit for 3 seconds, so it is not a short burst.
4. **Blocked.** The attacker's own switch starts throwing its traffic away. This happens 3 to 4 seconds after the attack starts.
5. **Recovered.** A real visitor's page loads normally again, 6 to 7 seconds after the attack starts. The attacker is still blocked.

## Who says what

This split is for four people. With fewer, join parts 1 and 2, or 3 and 4.

| Part | Topic | Say |
|---|---|---|
| 1 | The problem | "A website can be taken down by one machine sending too many requests. Normally a person has to notice and react. We wanted the network to do it." |
| 2 | How it is built | "In a normal network each switch decides for itself. In SDN one controller tells all switches what to do, so one decision can be applied exactly where the attacker is connected." |
| 3 | The live demo | Runs `DEMO_SCRIPT.md`: the attack without protection, then the same attack with protection. |
| 4 | Results and limits | "We ran 25 test runs. With a fixed limit the block was in place after 4.3 seconds on average. No innocent machine was ever blocked in those runs. It also has limits, and we know what they are." |

## The two newer attacks

* **An attack from 3 machines.** Three machines send about 35 requests per second each. The limit is 50, so each one alone looks fine.
  CYBERNEX adds them up, sees they are over the group limit of 75, and blocks all three. The ordinary visitor stays free.
* **Password guessing.** One machine sends 6 wrong passwords per second. That is far below 50 requests, but the website
  counts failed logins and the limit for those is 2 per second.

The system watches for both by itself. They have no button in the demo, and they are not part of the 25 recorded runs below.
Counting failed logins needs a policy for it, for example: "Protect the web server: block any host with more than 2 failed
logins per second for 3 seconds, block it for 30 seconds".

## Results to quote

These are from 25 recorded runs, 5 of each kind, using a packet flood. They are on the Analytics page.

| Attack | Result |
|---|---|
| Heavy flood, fixed limit | Caught 5 of 5, blocked after 4.3 s on average |
| Quiet attack under the limit, fixed limit | Missed 5 of 5. This is why we added adaptive detection |
| Quiet attack under the limit, adaptive | Caught 5 of 5, blocked after 4.0 s on average |
| Innocent machines blocked by mistake | 0 |

## Limitations, and what to answer

| Limitation | If they ask |
|---|---|
| An attack spread very thinly over many machines is not caught | "We catch a group when each machine sends over a quarter of the limit and together they pass one and a half times the limit. If each one looks like a normal visitor, we miss it." |
| Several very busy but honest machines could look like a group | "Yes. We keep the 3-second wait and leave protected machines alone, and the administrator can unblock with one click." |
| Content is not read | "We count requests and failed logins. Very slow guessing, or an attack hidden in a normal request, needs a web application firewall." |
| The first 3 to 4 seconds get through | "That wait is deliberate. Blocking at once would punish a real person who has a short burst. It is a setting in the policy, from 1 second up." |
| Blocking is by address | "People sharing one address would all be blocked. A faked address could get the wrong machine blocked." |
| Everything is virtual, on one laptop | "The switches are software, but they speak the same OpenFlow 1.3 as real ones. We have not tested on hardware." |
| It does not protect the public Rydex site | "It can only block traffic that passes through switches it controls. We protect a copy inside the lab." |
| There is one controller | "If it stops, blocks already on the switches stay. New attacks are not blocked until it is back." |
| Web requests are counted by the web server itself | "If the server stopped reporting, the web policy would have no numbers. Packet policies use the switches' own counters." |
| Only IPv4 is handled | "The lab uses IPv4. IPv6 would need its own rules." |
| The dashboard has one kind of user and works only on this laptop | "That is the safe choice for a lab. Real use needs HTTPS and user roles." |

## What we would do next

1. Try group detection with many more machines. We tested it with three.
2. Slow a suspicious machine down first, and block it only if it continues. The rate limit already exists.
3. Add a second controller as a backup.
4. Try it on a real OpenFlow switch.
