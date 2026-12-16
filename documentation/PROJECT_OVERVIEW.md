# SENTRY-NG — Project Overview

**Full title:** Intent-Based Self-Defending Network Using Software-Defined Networking (SDN)
**Category:** Next Generation Networking (NGN) · SDN · Network Automation · Cybersecurity

## 1. Problem Statement

In traditional networks, an administrator must notice suspicious traffic, investigate it, and
manually reconfigure devices to contain it. This is slow, error-prone and does not scale. Control
logic is distributed across individual devices, so a network-wide security intention ("protect the
web server from request floods") cannot be expressed once and enforced everywhere.

SDN separates the control plane from the data plane. A logically central controller can observe
the whole network and program every switch through a standard protocol (OpenFlow). SENTRY-NG uses
this property to build a network that defends itself according to administrator intent.

## 2. Objectives

1. Emulate a small university network (clients, web server, test host, two OpenFlow switches).
2. Control it with a Python SDN controller over OpenFlow 1.3.
3. Continuously collect flow-level (switch) and application-level (web server) measurements.
4. Let administrators express security intent through a structured builder and a restricted
   natural-language parser, and compile it into validated policies.
5. Detect policy violations (fixed threshold) and anomalies (adaptive baseline, research extension).
6. Automatically mitigate with narrowly scoped OpenFlow rules (rate-limit or temporary block).
7. Automatically recover when temporary restrictions expire, with anti-flapping safeguards.
8. Explain every decision (which measurement, which policy, which rule, which switch, what result).
9. Provide a secure administrator dashboard backed only by real data.
10. Measure detection, mitigation and recovery performance and compare detection approaches.

## 3. Scope

**In scope**
- Isolated Mininet virtual network on the development machine.
- One SDN controller, two Open vSwitch switches, 4 clients, 1 web server, 1 test host.
- Volumetric / request-rate abuse from a single source address against a lab target.
- Temporary block, rate limit, monitor-only and warning responses.
- QoS prioritisation of administrative services (advanced feature).

**Out of scope**
- Production-grade or distributed DDoS protection.
- Deep packet inspection, TLS inspection, malware detection.
- Spoofed-source or large botnet attacks (only discussed as a limitation).
- Any traffic generation outside the isolated Mininet network.

## 4. End-to-End Workflow

1. Administrator signs in to the dashboard.
2. Administrator defines an intent, e.g. *"Protect the web server. If a source sends more than
   500 HTTP requests per second for 5 consecutive seconds, block it for 60 seconds."*
3. Intent Engine parses it into a candidate policy; the deterministic validator accepts or rejects it.
4. Monitoring collects switch flow counters and web-server per-source request counts.
5. Detection Engine evaluates each source against enabled policies → NORMAL / WARNING / CRITICAL.
6. Decision Engine selects the response permitted by the policy, checking allowlists, safe mode
   and duplicate suppression.
7. Controller installs the OpenFlow rule on the switch nearest the source.
8. Controller confirms the switch accepted the rule (barrier + flow-stats read-back).
9. The incident, with its explanation, is stored and pushed to the dashboard.
10. On expiry the rule is removed, the source is re-evaluated, and recovery is recorded.

## 5. Honesty Rules for this Project

- No fabricated metrics, hosts, incidents or mitigation events anywhere in the product.
- Mock data only in clearly labelled tests or previews.
- No performance figure is stated unless it has been measured, with method and run count.
- Limitations of a small emulated network are documented alongside results.
