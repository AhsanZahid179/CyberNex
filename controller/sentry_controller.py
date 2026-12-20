"""CYBERNEX SDN controller application (OS-Ken, OpenFlow 1.3).

Responsibilities (and nothing else; policy decisions live in the backend):
* switch handshake, table layout, table-miss
* L2/L3 learning forwarding with per (ipv4_src, ipv4_dst) flows so switches count traffic per source
* host location learning, accepted only when it matches the configured lab topology
* periodic flow/port statistics polling, served to the backend as raw cumulative counters
* managed security rules (block / rate limit) installed on request, verified by barrier and
  read-back, removed by exact cookie

Table layout
    table 0 (security):   prio 2000 drop by ipv4_src (block)
                          prio 1000 meter + goto 1 by ipv4_src (rate limit)
                          prio 0    goto table 1
    table 1 (forwarding): prio 10   learned flows (IPv4 per src/dst pair, ARP per MAC pair)
                          prio 5    drop a sender that uses an address that is not its own (10 s)
                          prio 0    send to controller
"""
from __future__ import annotations

import itertools
import logging
import threading
import time
from typing import Optional

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.lib.packet import arp, ethernet, ether_types, ipv4, packet
from os_ken.ofproto import ofproto_v1_3

from controller import rules as R
from network import network_config as net

LOG = logging.getLogger("sentry.controller")

FORWARD_IDLE_TIMEOUT = 30
FALSE_SENDER_TIMEOUT = 10
STATS_INTERVAL = 1.0
REQUEST_TIMEOUT = 3.0
PACKET_IN_BUDGET_PER_SEC = 500  # per switch; excess packet-ins are dropped, not processed
MAX_HOSTS = 256


class _Waiter:
    __slots__ = ("event", "replies", "error")

    def __init__(self):
        self.event = threading.Event()
        self.replies = []
        self.error = None


class SentryController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started_at = time.time()
        self.lock = threading.RLock()
        self.datapaths = {}  # dpid -> Datapath
        self.switch_info = {}  # dpid -> dict (connected, connected_at, disconnected_at, meter_features)
        self.mac_to_port = {}  # dpid -> {mac: port}
        self.hosts = {}  # mac -> dict(ip, dpid, port, host_id, last_seen)
        self.stats = {}  # dpid -> dict(timestamp, flows, ports, managed)
        self._partial = {}  # (dpid, kind) -> list of bodies while multipart replies arrive
        self.rules = {}  # rule_id -> dict describing the managed rule this controller installed
        self.meter_ids = {}  # rule_id -> meter id
        self.flow_removed_log = []  # recent removals of managed rules (by timeout etc.)
        self._waiters = {}  # (dpid, xid) -> _Waiter
        self._xid = itertools.count(0x40000000)
        self._xid_lock = threading.Lock()
        self._pin_budget = {}  # dpid -> (second, count)
        self.configured_dpids = {s.dpid for s in net.SWITCHES}
        self.switch_names = {s.dpid: s.name for s in net.SWITCHES}
        self.config_hosts_by_mac = {h.mac: h for h in net.HOSTS}
        hub.spawn(self._stats_loop)

    # ------------------------------------------------------------------ helpers
    def _next_xid(self) -> int:
        with self._xid_lock:
            return next(self._xid) & 0xFFFFFFFF

    def _send(self, dp, msg) -> int:
        xid = self._next_xid()
        msg.set_xid(xid)
        dp.send_msg(msg)
        return xid

    def _send_and_wait(self, dp, msg, timeout=REQUEST_TIMEOUT) -> _Waiter:
        xid = self._next_xid()
        msg.set_xid(xid)
        waiter = _Waiter()
        with self.lock:
            self._waiters[(dp.id, xid)] = waiter
        try:
            dp.send_msg(msg)
            waiter.event.wait(timeout)
            if not waiter.event.is_set():
                waiter.error = waiter.error or "timeout waiting for switch reply"
            return waiter
        finally:
            with self.lock:
                self._waiters.pop((dp.id, xid), None)

    def _route_reply(self, ev, done: bool) -> bool:
        """Deliver a reply to a waiting request. Returns True if someone was waiting."""
        msg = ev.msg
        with self.lock:
            waiter = self._waiters.get((msg.datapath.id, msg.xid))
        if waiter is None:
            return False
        waiter.replies.append(msg)
        if done:
            waiter.event.set()
        return True

    def _add_flow(self, dp, table_id, priority, match, instructions, cookie=0, idle=0, hard=0, flags=0):
        p = dp.ofproto_parser
        mod = p.OFPFlowMod(datapath=dp, cookie=cookie, table_id=table_id, priority=priority, match=match,
                           instructions=instructions, idle_timeout=idle, hard_timeout=hard, flags=flags,
                           buffer_id=dp.ofproto.OFP_NO_BUFFER)
        return self._send(dp, mod)

    # ------------------------------------------------------------------ switch lifecycle
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        if dp.id not in self.configured_dpids:
            LOG.warning("rejecting unknown switch dpid=%016x", dp.id)
            dp.close()
            return
        # Start from a clean forwarding table; managed rules (table 0, our cookie namespace)
        # are left in place so a controller restart does not silently lift a block. The backend
        # reconciles them through GET /api/v1/rules.
        self._send(dp, p.OFPFlowMod(datapath=dp, table_id=R.TABLE_FORWARDING, command=ofp.OFPFC_DELETE,
                                    out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY, match=p.OFPMatch()))
        # table 0 default: continue to forwarding
        self._add_flow(dp, R.TABLE_SECURITY, R.PRIO_TABLE_MISS, p.OFPMatch(),
                       [p.OFPInstructionGotoTable(R.TABLE_FORWARDING)])
        # table 1 miss: to controller (full packet)
        self._add_flow(dp, R.TABLE_FORWARDING, R.PRIO_TABLE_MISS, p.OFPMatch(),
                       [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                                [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])])
        self._send(dp, p.OFPMeterFeaturesStatsRequest(dp, 0))
        LOG.info("switch %s (dpid=%016x) configured", self.switch_names.get(dp.id), dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change(self, ev):
        dp = ev.datapath
        if dp.id is None or dp.id not in self.configured_dpids:
            return
        with self.lock:
            info = self.switch_info.setdefault(dp.id, {"meter_features": None})
            if ev.state == MAIN_DISPATCHER:
                self.datapaths[dp.id] = dp
                info.update(connected=True, connected_at=time.time(), disconnected_at=None)
                LOG.info("switch %016x connected", dp.id)
            elif ev.state == DEAD_DISPATCHER and self.datapaths.get(dp.id) is dp:
                del self.datapaths[dp.id]
                self.mac_to_port.pop(dp.id, None)
                self.stats.pop(dp.id, None)
                info.update(connected=False, disconnected_at=time.time())
                for w_key in [k for k in self._waiters if k[0] == dp.id]:
                    self._waiters[w_key].error = "switch disconnected"
                    self._waiters[w_key].event.set()
                LOG.warning("switch %016x disconnected", dp.id)

    @set_ev_cls(ofp_event.EventOFPMeterFeaturesStatsReply, MAIN_DISPATCHER)
    def meter_features(self, ev):
        if self._route_reply(ev, True):
            return
        body = ev.msg.body
        feats = body[0] if body else None
        with self.lock:
            self.switch_info.setdefault(ev.msg.datapath.id, {})["meter_features"] = None if feats is None else {
                "max_meter": feats.max_meter, "band_types": feats.band_types,
                "capabilities": feats.capabilities, "max_bands": feats.max_bands}

    # ------------------------------------------------------------------ forwarding
    def _packet_in_allowed(self, dpid) -> bool:
        second = int(time.monotonic())
        last_second, count = self._pin_budget.get(dpid, (second, 0))
        if last_second != second:
            last_second, count = second, 0
        count += 1
        self._pin_budget[dpid] = (last_second, count)
        return count <= PACKET_IN_BUDGET_PER_SEC

    def _learn_host(self, dpid, port, mac, ip):
        spec = self.config_hosts_by_mac.get(mac)
        if spec is None or self.switch_names.get(dpid) != spec.switch:
            return  # only configured hosts on their own (edge) switch are learned as locations
        if ip is not None and ip != spec.ip:
            LOG.warning("host %s claims ip %s but is configured as %s; ignored", mac, ip, spec.ip)
            ip = None
        with self.lock:
            if mac not in self.hosts and len(self.hosts) >= MAX_HOSTS:
                return
            entry = self.hosts.setdefault(mac, {"ip": None, "host_id": spec.host_id})
            entry.update(dpid=dpid, port=port, last_seen=time.time())
            if ip:
                entry["ip"] = ip

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        if not self._packet_in_allowed(dp.id):
            return
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype in (ether_types.ETH_TYPE_LLDP, ether_types.ETH_TYPE_IPV6):
            return  # the lab is IPv4-only
        src, dst = eth.src, eth.dst

        ip4 = pkt.get_protocol(ipv4.ipv4)
        arp_pkt = pkt.get_protocol(arp.arp)
        src_ip = ip4.src if ip4 else (arp_pkt.src_ip if arp_pkt else None)
        if ip4 and not (net.is_lab_ip(ip4.src) and net.is_lab_ip(ip4.dst)):
            return  # never forward anything that is not lab-internal
        if arp_pkt and not (net.is_lab_ip(arp_pkt.src_ip) and net.is_lab_ip(arp_pkt.dst_ip)):
            return

        if not R.true_sender(self.switch_names.get(dp.id), in_port, src, src_ip):
            self._drop_false_sender(dp, in_port, src, eth.ethertype, src_ip)
            return

        table = self.mac_to_port.setdefault(dp.id, {})
        table[src] = in_port
        self._learn_host(dp.id, in_port, src, src_ip)

        out_port = table.get(dst, ofp.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
            if ip4:
                match = p.OFPMatch(in_port=in_port, eth_type=ether_types.ETH_TYPE_IP,
                                   ipv4_src=ip4.src, ipv4_dst=ip4.dst)
                self._add_flow(dp, R.TABLE_FORWARDING, R.PRIO_FORWARDING, match, inst,
                               cookie=R.FORWARDING_COOKIE, idle=FORWARD_IDLE_TIMEOUT)
            elif arp_pkt:
                match = p.OFPMatch(in_port=in_port, eth_type=ether_types.ETH_TYPE_ARP, eth_src=src, eth_dst=dst,
                                   arp_spa=arp_pkt.src_ip)
                self._add_flow(dp, R.TABLE_FORWARDING, R.PRIO_FORWARDING, match, inst,
                               cookie=R.FORWARDING_COOKIE, idle=FORWARD_IDLE_TIMEOUT)
        out = p.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, in_port=in_port,
                             actions=actions, data=msg.data)
        self._send(dp, out)

    def _drop_false_sender(self, dp, in_port, mac, eth_type, ip) -> None:
        """A blocked machine must not get back in with another address, nor pretend to be a protected one."""
        fields = {"in_port": in_port, "eth_src": mac, "eth_type": eth_type}
        if ip is not None:
            fields["ipv4_src" if eth_type == ether_types.ETH_TYPE_IP else "arp_spa"] = ip
        self._add_flow(dp, R.TABLE_FORWARDING, R.PRIO_FALSE_SENDER, dp.ofproto_parser.OFPMatch(**fields), [],
                       hard=FALSE_SENDER_TIMEOUT)
        LOG.warning("false sender on %s port %s: mac %s ip %s dropped", self.switch_names.get(dp.id), in_port, mac, ip)

    # ------------------------------------------------------------------ statistics
    def _stats_loop(self):
        while True:
            hub.sleep(STATS_INTERVAL)
            with self.lock:
                dps = list(self.datapaths.values())
            for dp in dps:
                p, ofp = dp.ofproto_parser, dp.ofproto
                try:
                    self._send(dp, p.OFPFlowStatsRequest(dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY,
                                                         0, 0, p.OFPMatch()))
                    self._send(dp, p.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY))
                except Exception:  # a switch can vanish between the copy and the send
                    LOG.exception("stats request failed for %016x", dp.id)

    def _collect(self, ev, kind):
        """Accumulate multipart bodies; return the full list when the last part arrived."""
        msg = ev.msg
        key = (msg.datapath.id, kind, msg.xid)
        parts = self._partial.setdefault(key, [])
        parts.extend(msg.body)
        if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            return None
        return self._partial.pop(key)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats(self, ev):
        more = ev.msg.flags & ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE
        if self._route_reply(ev, not more):
            return
        body = self._collect(ev, "flow")
        if body is None:
            return
        now = time.time()
        flows, managed = [], []
        for st in body:
            m = st.match
            if R.is_managed_cookie(st.cookie):
                managed.append({"cookie": R.cookie_hex(st.cookie), "rule_id": R.rule_id_from_cookie(st.cookie),
                                "table": st.table_id, "priority": st.priority, "packets": st.packet_count,
                                "bytes": st.byte_count, "ipv4_src": m.get("ipv4_src")})
            elif st.table_id == R.TABLE_FORWARDING and st.cookie == R.FORWARDING_COOKIE and "ipv4_src" in m:
                flows.append({"in_port": m.get("in_port"), "ipv4_src": m.get("ipv4_src"),
                              "ipv4_dst": m.get("ipv4_dst"), "packets": st.packet_count, "bytes": st.byte_count,
                              "duration": st.duration_sec + st.duration_nsec / 1e9})
        with self.lock:
            entry = self.stats.setdefault(ev.msg.datapath.id, {})
            # `mono` (CLOCK_MONOTONIC, shared by all processes on this kernel) is what rates are
            # computed from: it never jumps when the wall clock is corrected.
            entry.update(timestamp=now, mono=time.monotonic(), flows=flows, managed=managed)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats(self, ev):
        body = self._collect(ev, "port")
        if body is None:
            return
        now = time.time()
        ports = [{"port_no": st.port_no, "rx_packets": st.rx_packets, "tx_packets": st.tx_packets,
                  "rx_bytes": st.rx_bytes, "tx_bytes": st.tx_bytes, "rx_dropped": st.rx_dropped,
                  "tx_dropped": st.tx_dropped, "rx_errors": st.rx_errors, "tx_errors": st.tx_errors}
                 for st in body if st.port_no < 0xFFFFFF00]
        with self.lock:
            entry = self.stats.setdefault(ev.msg.datapath.id, {})
            entry.update(port_timestamp=now, ports=ports)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply(self, ev):
        self._route_reply(ev, True)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_msg(self, ev):
        msg = ev.msg
        with self.lock:
            waiter = self._waiters.get((msg.datapath.id, msg.xid))
            # Errors for fire-and-forget mods are remembered so an install sequence can see them.
            self._recent_errors = getattr(self, "_recent_errors", {})
            self._recent_errors[(msg.datapath.id, msg.xid)] = (msg.type, msg.code)
            if len(self._recent_errors) > 200:
                for k in list(self._recent_errors)[:100]:
                    del self._recent_errors[k]
        LOG.warning("OpenFlow error from %016x xid=%s type=%s code=%s", msg.datapath.id, msg.xid, msg.type, msg.code)
        if waiter is not None:
            waiter.error = f"switch error type={msg.type} code={msg.code}"
            waiter.event.set()

    def _error_for(self, dpid, xid):
        with self.lock:
            return getattr(self, "_recent_errors", {}).get((dpid, xid))

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed(self, ev):
        msg = ev.msg
        if not R.is_managed_cookie(msg.cookie):
            return
        ofp = msg.datapath.ofproto
        reason = {ofp.OFPRR_IDLE_TIMEOUT: "idle_timeout", ofp.OFPRR_HARD_TIMEOUT: "hard_timeout",
                  ofp.OFPRR_DELETE: "deleted"}.get(msg.reason, str(msg.reason))
        rule_id = R.rule_id_from_cookie(msg.cookie)
        with self.lock:
            rule = self.rules.get(rule_id)
            # Any removal of an installed rule ends it: timeouts, our own delete (remove_rule also
            # pops it; popping twice is harmless) and deletes we did not make, e.g. a switch reset.
            # Keeping a stale entry would refuse every later restriction of that source.
            if rule is not None and rule.get("state") == "installed":
                self.rules.pop(rule_id, None)
                live = self.datapaths.get(msg.datapath.id) is msg.datapath
                self._free_meter(msg.datapath if live else None, rule_id)
            self.flow_removed_log.append({"rule_id": rule_id, "cookie": R.cookie_hex(msg.cookie),
                                          "dpid": f"{msg.datapath.id:016x}", "reason": reason,
                                          "packets": msg.packet_count, "at": time.time()})
            del self.flow_removed_log[:-100]
        LOG.info("managed rule %s removed by switch (%s)", rule_id, reason)

    # ------------------------------------------------------------------ managed rules (called from REST threads)
    def connected_dpids(self) -> set:
        with self.lock:
            return set(self.datapaths)

    def _dump_managed(self, dp, cookie=None):
        p, ofp = dp.ofproto_parser, dp.ofproto
        if cookie is None:
            c, mask = R.MANAGED_NAMESPACE << R.NAMESPACE_SHIFT, R.NAMESPACE_MASK
        else:
            c, mask = cookie, R.FULL_MASK
        req = p.OFPFlowStatsRequest(dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY, c, mask, p.OFPMatch())
        w = self._send_and_wait(dp, req)
        if w.error:
            return None, w.error
        found = []
        for reply in w.replies:
            for st in reply.body:
                found.append({"cookie": R.cookie_hex(st.cookie), "rule_id": R.rule_id_from_cookie(st.cookie),
                              "table": st.table_id, "priority": st.priority, "packets": st.packet_count,
                              "bytes": st.byte_count, "ipv4_src": st.match.get("ipv4_src"),
                              "hard_timeout": st.hard_timeout,
                              "duration": st.duration_sec + st.duration_nsec / 1e9})
        return found, None

    def _barrier(self, dp):
        w = self._send_and_wait(dp, dp.ofproto_parser.OFPBarrierRequest(dp))
        return w.error

    def _alloc_meter(self, rule_id) -> Optional[int]:
        used = set(self.meter_ids.values())
        for mid in range(1, R.MAX_METERS + 1):
            if mid not in used:
                self.meter_ids[rule_id] = mid
                return mid
        return None

    def _free_meter(self, dp, rule_id):
        mid = self.meter_ids.pop(rule_id, None)
        if mid is not None and dp is not None:
            p, ofp = dp.ofproto_parser, dp.ofproto
            self._send(dp, p.OFPMeterMod(dp, command=ofp.OFPMC_DELETE, flags=0, meter_id=mid, bands=[]))

    def _prune_if_gone(self, source_ip: str) -> None:
        """Drop a registry entry for source_ip whose rule is verifiably no longer on its switch
        (e.g. the switch was reset and the flow-removed message never arrived)."""
        with self.lock:
            stale = [dict(r) for r in self.rules.values()
                     if r["source_ip"] == source_ip and r.get("state") == "installed"
                     and time.time() - r.get("installed_at", 0) > 2]
        for r in stale:
            dpid = int(r["dpid"], 16)
            with self.lock:
                dp = self.datapaths.get(dpid)
            if dp is None:
                continue  # cannot verify; keep the entry
            found, err = self._dump_managed(dp, int(r["cookie"], 16))
            if err is None and not found:
                with self.lock:
                    if self.rules.get(r["rule_id"], {}).get("state") == "installed":
                        self.rules.pop(r["rule_id"], None)
                        self._free_meter(dp, r["rule_id"])
                LOG.warning("rule %s for %s was no longer on %s; registry entry dropped",
                            r["rule_id"], source_ip, r["switch"])

    def install_rule(self, req: R.RuleRequest) -> tuple:
        """Install, barrier, read back. Returns (http_status, body)."""
        self._prune_if_gone(req.source_ip)
        with self.lock:
            dp = self.datapaths.get(req.dpid)
            if dp is None:
                return 503, {"error": "switch not connected"}
            if req.rule_id in self.rules:
                return 409, {"error": "rule_id already installed"}
            for r in self.rules.values():
                if r["source_ip"] == req.source_ip:
                    return 409, {"error": f"source already restricted by rule {r['rule_id']}"}
            # reserve the id now so two concurrent requests cannot both pass the checks
            self.rules[req.rule_id] = {"rule_id": req.rule_id, "state": "installing", "source_ip": req.source_ip}
        p, ofp = dp.ofproto_parser, dp.ofproto
        cookie = R.managed_cookie(req.rule_id)
        match = p.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=req.source_ip)
        xids = []
        meter_id = None
        try:
            if req.kind == "block":
                priority = R.PRIO_BLOCK
                inst = []  # no instructions = drop
            else:
                priority = R.PRIO_RATE_LIMIT
                with self.lock:
                    meter_id = self._alloc_meter(req.rule_id)
                if meter_id is None:
                    raise RuntimeError("no free meter ids")
                band = p.OFPMeterBandDrop(rate=req.kbps, burst_size=max(16, req.kbps // 10))
                xids.append(self._send(dp, p.OFPMeterMod(dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_KBPS | ofp.OFPMF_BURST,
                                                         meter_id=meter_id, bands=[band])))
                inst = [p.OFPInstructionMeter(meter_id), p.OFPInstructionGotoTable(R.TABLE_FORWARDING)]
            xids.append(self._add_flow(dp, R.TABLE_SECURITY, priority, match, inst, cookie=cookie,
                                       hard=req.hard_timeout, flags=ofp.OFPFF_SEND_FLOW_REM | ofp.OFPFF_CHECK_OVERLAP))
            err = self._barrier(dp)
            if err:
                raise RuntimeError(f"barrier failed: {err}")
            for xid in xids:
                e = self._error_for(dp.id, xid)
                if e:
                    raise RuntimeError(f"switch rejected the rule (OpenFlow error type={e[0]} code={e[1]})")
            found, err = self._dump_managed(dp, cookie)
            if err or not found:
                raise RuntimeError(f"rule not found on switch after install ({err or 'missing'})")
        except Exception as exc:
            self._delete_cookie(dp, cookie)
            with self.lock:
                self.rules.pop(req.rule_id, None)
                self._free_meter(dp, req.rule_id)
            LOG.warning("install of rule %s failed: %s", req.rule_id, exc)
            return 502, {"error": str(exc), "rolled_back": True}
        record = {"rule_id": req.rule_id, "cookie": R.cookie_hex(cookie), "kind": req.kind,
                  "source_ip": req.source_ip, "dpid": f"{req.dpid:016x}", "switch": self.switch_names[req.dpid],
                  "priority": priority, "table": R.TABLE_SECURITY, "hard_timeout": req.hard_timeout,
                  "kbps": req.kbps, "meter_id": meter_id, "installed_at": time.time(), "verified": True,
                  "state": "installed"}
        with self.lock:
            self.rules[req.rule_id] = record
        LOG.info("installed %s rule %s for %s on %s", req.kind, req.rule_id, req.source_ip, record["switch"])
        return 200, record

    def _delete_cookie(self, dp, cookie):
        p, ofp = dp.ofproto_parser, dp.ofproto
        mod = p.OFPFlowMod(datapath=dp, cookie=cookie, cookie_mask=R.FULL_MASK, table_id=ofp.OFPTT_ALL,
                           command=ofp.OFPFC_DELETE, out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                           match=p.OFPMatch())
        self._send(dp, mod)

    def remove_rule(self, rule_id: int, dpid: Optional[int]) -> tuple:
        cookie = R.managed_cookie(rule_id)
        with self.lock:
            rule = self.rules.get(rule_id)
            if dpid is None and rule is not None:
                dpid = int(rule["dpid"], 16)
            dps = [self.datapaths[dpid]] if dpid in self.datapaths else \
                ([] if dpid is not None else list(self.datapaths.values()))
        if not dps:
            return 503, {"error": "switch not connected"}
        removed_from = []
        for dp in dps:
            self._delete_cookie(dp, cookie)
            err = self._barrier(dp)
            if err:
                return 502, {"error": f"barrier failed: {err}"}
            found, err = self._dump_managed(dp, cookie)
            if err:
                return 502, {"error": f"could not verify removal: {err}"}
            if found:
                return 502, {"error": "rule still present after delete"}
            removed_from.append(f"{dp.id:016x}")
            with self.lock:
                self._free_meter(dp, rule_id)
        with self.lock:
            self.rules.pop(rule_id, None)
        LOG.info("removed rule %s", rule_id)
        return 200, {"rule_id": rule_id, "cookie": R.cookie_hex(cookie), "removed": True, "verified_on": removed_from}

    def list_rules(self) -> dict:
        """Live dump of managed rules from every connected switch (source of truth for reconciliation)."""
        with self.lock:
            dps = list(self.datapaths.values())
            known = {k: dict(v) for k, v in self.rules.items()}
        live, errors = {}, {}
        for dp in dps:
            found, err = self._dump_managed(dp)
            if err:
                errors[f"{dp.id:016x}"] = err
            else:
                live[f"{dp.id:016x}"] = found
        return {"switches": live, "errors": errors, "registry": list(known.values()),
                "removed_by_switch": list(self.flow_removed_log)}

    # ------------------------------------------------------------------ snapshots for the REST API
    def status_snapshot(self) -> dict:
        now = time.time()
        with self.lock:
            switches = []
            for s in net.SWITCHES:
                info = self.switch_info.get(s.dpid, {})
                st = self.stats.get(s.dpid, {})
                switches.append({"name": s.name, "dpid": f"{s.dpid:016x}", "connected": s.dpid in self.datapaths,
                                 "connected_at": info.get("connected_at"),
                                 "disconnected_at": info.get("disconnected_at"),
                                 "meter_features": info.get("meter_features"),
                                 "ports": len(st.get("ports", [])),
                                 "flows": len(st.get("flows", [])),
                                 "stats_age_seconds": round(now - st["timestamp"], 2) if "timestamp" in st else None})
            hosts = [{"mac": mac, "ip": h.get("ip"), "host_id": h.get("host_id"),
                      "switch": self.switch_names.get(h.get("dpid")), "dpid": f"{h['dpid']:016x}",
                      "port": h.get("port"), "last_seen": h.get("last_seen")}
                     for mac, h in sorted(self.hosts.items())]
            return {"controller": "sentry-ng/os-ken", "openflow": "1.3", "started_at": self.started_at,
                    "uptime_seconds": round(now - self.started_at, 1), "switches": switches, "hosts": hosts,
                    "links": [{"a": a, "b": b} for a, b in net.SWITCH_LINKS],
                    "managed_rules": len([r for r in self.rules.values() if r.get("state") == "installed"])}

    def stats_snapshot(self) -> dict:
        with self.lock:
            return {"switches": {f"{dpid:016x}": {"name": self.switch_names.get(dpid), **{k: v for k, v in st.items()}}
                                 for dpid, st in self.stats.items()},
                    "generated_at": time.time()}
