# SPDX-License-Identifier: Apache-2.0
"""PG is the DNS client, upstream resolver and remote TCP/UDP peer."""

import time
from struct import unpack_from

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP, wrpcap

from lab import instance, wait

CLIENT = "203.0.113.2"
SERVER = "192.0.2.2"
REAL = "198.51.100.42"
DEST = "198.51.100.53"
POLICY = "rules:\n  - MATCH,DIRECT\n"
DNS_CONFIG = POLICY + """dns:
  enable: true
  nameserver: [192.0.2.2:5300]
"""
NORMAL = DNS_CONFIG + "  enhanced-mode: normal\n"
CONFIG = DNS_CONFIG.replace(POLICY, """rules:
  - IP-CIDR,198.51.100.0/24,REJECT,no-resolve
  - DOMAIN-KEYWORD,one.,DIRECT
  - DOMAIN-REGEX,^two[.]example$,DIRECT
  - DOMAIN-SUFFIX,example,DIRECT
  - MATCH,REJECT
""") + """  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/29
  fake-ip-filter: ['+.bypass.example']
"""


class Wire:
    def __init__(self, lab):
        self.lab = lab
        self.offset = [24] * 3
        self.paths = [lab.root / f"pg{i}.pcap" for i in range(3)]
        self.serial = 0
        for i, path in enumerate(self.paths):
            lab.cli(f"packet-generator capture pg{i} pcap {path}")

    def send(self, packet, interface=2, worker=0):
        self.serial += 1
        name = f"inject{self.serial}"
        path = self.lab.root / f"{name}.pcap"
        wrpcap(str(path), [packet])
        self.lab.cli(
            f"packet-generator new {{ name {name} worker {worker} limit 1 "
            f"node ip4-input interface pg{interface} pcap {path} }}"
        )
        self.lab.cli(f"packet-generator enable-stream {name}")

    def read(self, interface):
        path = self.paths[interface]
        if not path.exists():
            return
        data = path.read_bytes()
        pos = self.offset[interface]
        while pos + 16 <= len(data):
            end = pos + 16 + unpack_from("<I", data, pos + 8)[0]
            if end > len(data):
                return
            frame = Ether(data[pos + 16 : end])
            self.offset[interface] = pos = end
            if IP in frame:
                return frame[IP]

    def receive(self, interface, src, dst, proto, port):
        packet = wait(lambda: self.read(interface))
        assert (packet.src, packet.dst) == (src, dst), packet.summary()
        assert proto in packet and packet[proto].dport == port, packet.summary()
        # Strip Ethernet padding and recompute checksums from the wire bytes.
        raw = bytes(packet)[: packet.len]
        rebuilt = IP(raw)
        del rebuilt.chksum
        del rebuilt[proto].chksum
        assert bytes(rebuilt) == raw, packet.show(dump=True)
        return rebuilt[proto]

    def quiet(self):
        time.sleep(0.06)
        for i in range(3):
            packet = self.read(i)
            assert packet is None, (i, packet.summary())

    def upstream(self, name):
        udp = self.receive(0, "192.0.2.1", SERVER, UDP, 5300)
        query = DNS(bytes(udp.payload))
        assert not query.qr and query.qd.qtype == 1
        assert query.qd.qname.lower() == name.lower().encode() + b"."
        return udp, query

    def answer(self, name):
        self.respond(*self.upstream(name))

    def respond(self, udp, query):
        reply = DNS(
            id=query.id,
            qr=1,
            rd=1,
            ra=1,
            qd=query.qd,
            an=DNSRR(rrname=query.qd.qname, ttl=180, rdata=REAL),
        )
        self.send(
            IP(src=SERVER, dst="192.0.2.1") / UDP(sport=5300, dport=udp.sport) / reply,
            interface=0,
            worker=self.lab.worker,
        )

    def query(self, name, upstream=False, rcode=0):
        tid = 1000 + self.serial
        port = 30000 + self.serial
        self.send(
            IP(src=CLIENT, dst=DEST)
            / UDP(sport=port, dport=53)
            / DNS(id=tid, qd=DNSQR(qname=name)),
            worker=self.lab.worker,
        )
        if upstream:
            self.answer(name)
        udp = self.receive(2, DEST, CLIENT, UDP, port)
        reply = udp[DNS]
        assert udp.sport == 53 and reply.qr and reply.id == tid
        assert (
            reply.rcode == rcode
            and reply.qd.qname.lower() == name.lower().encode() + b"."
        )
        if rcode:
            assert not reply.ancount
            return
        assert reply.ancount == 1 and reply.an.type == 1 and reply.an.ttl > 0
        return reply.an.rdata


def concurrent_datagrams(wire, first, second):
    # Two sessions join the first lookup. Completing the other slot first
    # must release only its own packet, even though all targets resolve alike.
    def send(fake, port, payload):
        wire.send(IP(src=CLIENT, dst=fake) / UDP(sport=port, dport=9000) / payload)

    send(first, 4000, b"one")
    pending = wire.upstream("one.example")
    send(first, 4002, b"joined")
    send(second, 4000, b"two")
    wire.answer("two.example")
    packet = wire.receive(0, CLIENT, REAL, UDP, 9000)
    assert bytes(packet.payload) == b"two"
    wire.quiet()
    wire.respond(*pending)
    replies = [wire.receive(0, CLIENT, REAL, UDP, 9000) for _ in range(2)]
    ports = {bytes(reply.payload): reply.sport for reply in replies}
    assert set(ports) == {b"one", b"joined"}
    return [ports[b"one"], packet.sport]


def tcp(wire, fake):
    def send(flags, seq, ack, payload=b""):
        wire.send(
            IP(src=CLIENT, dst=fake)
            / TCP(sport=4001, dport=443, flags=flags, seq=seq, ack=ack)
            / payload
        )
        packet = wire.receive(0, CLIENT, REAL, TCP, 443)
        assert packet.flags == flags and packet.seq == seq and packet.ack == ack
        assert bytes(packet.payload) == payload
        return packet.sport

    def reply(flags, seq, ack, payload=b""):
        wire.send(
            IP(src=REAL, dst=CLIENT)
            / TCP(sport=443, dport=port, flags=flags, seq=seq, ack=ack)
            / payload,
            worker=wire.lab.worker,
        )
        packet = wire.receive(1, fake, CLIENT, TCP, 4001)
        assert packet.sport == 443 and packet.flags == flags
        assert packet.seq == seq and packet.ack == ack
        assert bytes(packet.payload) == payload

    port = send("S", 100, 0)
    reply("SA", 200, 101)
    assert send("A", 101, 201) == port
    assert send("PA", 101, 201, b"hello") == port
    reply("PA", 201, 106, b"world")
    send("FA", 106, 206)
    reply("FA", 206, 107)
    send("A", 107, 207)


def check_dns(build, root, workers, daemon):
    with instance(build, root, workers, daemon, POLICY) as lab:
        lab.network()
        lab.cli("ip route add 0.0.0.0/0 via 192.0.2.2 pg0")
        lab.configure(CONFIG)
        for state in ("embryonic", "established"):
            lab.cli(f"set sfdp timeout tenant 101 {state} 2")
        (pool,) = lab.api.mihomo_fakeip_dump()
        assert pool.pool.capacity == 3 and pool.pool.table_id == 101
        assert pool.filter.pattern == "+.bypass.example"
        (intercept,) = lab.api.mihomo_dns_intercept_dump()
        assert intercept.fakeip and intercept.table_id == 101
        wire = Wire(lab)
        first = wire.query("one.example")
        assert first == "198.18.0.4"
        assert lab.sync(CONFIG) == 0
        assert wire.query("One.EXAMPLE") == first
        second = wire.query("two.example")
        assert second == "198.18.0.5"
        wire.quiet()
        assert wire.query("www.bypass.example", upstream=True) == REAL
        assert wire.query("www.bypass.example") == REAL
        assert lab.count("dns/hits") > 0
        wire.quiet()
        # An unallocated address must not hit the routable default in FIB 0.
        wire.send(
            IP(src=CLIENT, dst="198.18.0.6") / UDP(sport=4200, dport=9000) / b"unknown"
        )
        wire.quiet()
        ports = concurrent_datagrams(wire, first, second)
        assert ports[0] != ports[1]
        for fake, port in zip((first, second), ports):
            wire.send(
                IP(src=REAL, dst=CLIENT) / UDP(sport=9000, dport=port) / fake.encode(),
                worker=lab.worker,
            )
            reply = wire.receive(1, fake, CLIENT, UDP, 4000)
            assert reply.sport == 9000 and bytes(reply.payload) == fake.encode()
        tcp(wire, first)
        third = wire.query("three.example")
        assert third == "198.18.0.6"
        wire.query("four.example", rcode=2)
        assert lab.count("fakeip/full") == 1
        assert lab.count("fakeip/in_use") == 3
        assert wire.query("one.example") == first
        # Withhold the answer. Neither the held packet nor the fake address
        # may reach the default route when the resolver times out.
        wire.send(IP(src=CLIENT, dst=third) / UDP(sport=4300, dport=9000) / b"timeout")
        wire.upstream("three.example")
        wait(lambda: lab.count("dns/timeouts") == 1)
        assert lab.count("dns/pending") == 0
        wait(lambda: not list(lab.api.sfdp_session_dump()))
        wire.quiet()
        lab.configure(NORMAL)
        assert not list(lab.api.mihomo_fakeip_dump())
        (intercept,) = lab.api.mihomo_dns_intercept_dump()
        assert intercept.table_id == 101 and not intercept.fakeip
        assert wire.query("ordinary.example", upstream=True) == REAL
        hits = lab.count("dns/hits")
        assert lab.sync(NORMAL) == 0
        assert wire.query("ordinary.example") == REAL
        assert lab.count("dns/hits") == hits + 1
        wire.quiet()
        lab.configure(POLICY)
        assert not list(lab.api.mihomo_dns_intercept_dump())
        assert not list(lab.api.mihomo_dns_resolver_dump())
        assert lab.count("dns/in_use") == lab.count("dns/pending") == 0
        # MATCH,DIRECT still exists. An old lease must remain quarantined.
        wire.send(IP(src=CLIENT, dst=first) / UDP(sport=4400, dport=9000) / b"stale")
        wire.quiet()
        wire.send(IP(src=CLIENT, dst=REAL) / UDP(sport=4401, dport=9000) / b"direct")
        assert bytes(wire.receive(0, CLIENT, REAL, UDP, 9000).payload) == b"direct"
        wait(lambda: not list(lab.api.sfdp_session_dump()))
        print("Fake-IP TCP/UDP, ordinary cache, shutdown quarantine", ports, flush=True)

        # SniffHost chooses DIRECT. With override disabled the original
        # mapped name still drives the asynchronous Session connect.
        mapped = CONFIG[CONFIG.index("dns:") :] + """sniffer:
  enable: true
  force-dns-mapping: false
  force-domain: ["*.example"]
  skip-dst-address: [198.18.0.0/15]
  sniff:
    HTTP: {ports: [8080], override-destination: false}
rules:
  - DOMAIN,direct.test,DIRECT
  - MATCH,REJECT
"""
        lab.configure(mapped)
        fake = wire.query("three.example")
        client = IP(src=CLIENT, dst=fake)
        wire.send(client / TCP(sport=4500, dport=8080, flags="S", seq=100))
        syn = wire.receive(1, fake, CLIENT, TCP, 4500)
        assert syn.flags == "SA"
        ack = (syn.seq + 1) & 0xFFFFFFFF
        wire.send(client / TCP(sport=4500, dport=8080, flags="A", seq=101, ack=ack))
        wire.send(
            client / TCP(sport=4500, dport=8080, flags="PA", seq=101, ack=ack)
            / b"GET / HTTP/1.1\r\nHost: direct.test\r\n\r\n"
        )
        wire.answer("three.example")
        upstream = wire.receive(0, "192.0.2.1", REAL, TCP, 8080)
        assert upstream.flags == "S"
        wire.send(
            IP(src=REAL, dst="192.0.2.1")
            / TCP(sport=8080, dport=upstream.sport, flags="RA", ack=upstream.seq + 1),
            interface=0,
        )
        wait(lambda: not list(lab.api.sfdp_session_dump()))
        print("Fake-IP sniff DIRECT via Session", flush=True)
