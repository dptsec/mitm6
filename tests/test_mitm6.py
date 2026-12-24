import argparse
import ipaddress
import json
import os
import sys
import tempfile
import types
import unittest


def _install_stubs_if_needed():
    try:
        import scapy.all  # noqa: F401
        import twisted.internet  # noqa: F401
        return False
    except ImportError:
        pass

    class LayerType(type):
        pass

    class FakePacket:
        def __init__(self, **kwargs):
            self.layers = {type(self): self}
            for key, val in kwargs.items():
                setattr(self, key, val)

        def _add_layer(self, other):
            for existing in list(self.layers.values()):
                for layer_cls, layer_obj in other.layers.items():
                    existing.layers[layer_cls] = layer_obj
            for layer_cls, layer_obj in other.layers.items():
                self.layers[layer_cls] = layer_obj

        def __truediv__(self, other):
            pkt = FakePacket()
            pkt.layers = dict(self.layers)
            for key, val in self.__dict__.items():
                if key != 'layers':
                    setattr(pkt, key, val)
            pkt._add_layer(other)
            return pkt

        def __itruediv__(self, other):
            self._add_layer(other)
            return self

        def __contains__(self, cls):
            return cls in self.layers

        def __getitem__(self, cls):
            if cls not in self.layers:
                raise IndexError(cls)
            return self.layers[cls]

    def make_layer(name):
        return LayerType(name, (FakePacket,), {})

    layer_names = [
        'Ether', 'IPv6', 'IP', 'UDP', 'ARP', 'DNS', 'DNSQR', 'DNSRR', 'DNSRRSOA',
        'ICMPv6ND_RA', 'DUID_LL', 'DHCP6_Solicit', 'DHCP6_Advertise',
        'DHCP6_Request', 'DHCP6_Renew', 'DHCP6_Reply', 'DHCP6OptClientFQDN',
        'DHCP6OptClientId', 'DHCP6OptServerId', 'DHCP6OptDNSServers',
        'DHCP6OptDNSDomains', 'DHCP6OptIAAddress', 'DHCP6OptIA_NA',
    ]
    layers = {name: make_layer(name) for name in layer_names}

    class FakeRoute:
        def route(self, _dst):
            return ('eth0', '192.168.1.99', '192.168.1.1')

    class FakeRoute6:
        routes = []

        def route(self, _dst):
            return ('eth0', 'fe80::9999', 'fe80::1')

    class FakeConf:
        iface = 'eth0'
        route = FakeRoute()
        route6 = FakeRoute6()

    class FakeAsyncSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.running = False
            self.stopped = False

        def start(self):
            self.running = True

        def stop(self, join=True):
            self.running = False
            self.stopped = True

    scapy_mod = types.ModuleType('scapy')
    scapy_all = types.ModuleType('scapy.all')
    for name in ['ARP', 'DNS', 'DNSQR', 'DNSRR', 'DNSRRSOA', 'Ether', 'IP', 'IPv6', 'UDP']:
        setattr(scapy_all, name, layers[name])
    scapy_all.conf = FakeConf()
    scapy_all.get_if_addr = lambda iface: '192.168.1.99'
    scapy_all.get_if_hwaddr = lambda iface: 'aa:bb:cc:dd:ee:ff'
    scapy_all.ls = lambda pkt: None
    scapy_all.sniff = lambda **kwargs: None

    scapy_arch = types.ModuleType('scapy.arch')
    scapy_arch.in6_getifaddr = lambda: [('fe80::9999', 0x20, 'eth0')]

    scapy_layers = types.ModuleType('scapy.layers')
    scapy_dhcp6 = types.ModuleType('scapy.layers.dhcp6')
    for name in [
        'DUID_LL', 'DHCP6_Solicit', 'DHCP6_Advertise', 'DHCP6_Request',
        'DHCP6_Renew', 'DHCP6_Reply', 'DHCP6OptClientFQDN', 'DHCP6OptClientId',
        'DHCP6OptServerId', 'DHCP6OptDNSServers', 'DHCP6OptDNSDomains',
        'DHCP6OptIAAddress', 'DHCP6OptIA_NA',
    ]:
        setattr(scapy_dhcp6, name, layers[name])

    scapy_inet6 = types.ModuleType('scapy.layers.inet6')
    scapy_inet6.ICMPv6ND_RA = layers['ICMPv6ND_RA']

    scapy_sendrecv = types.ModuleType('scapy.sendrecv')
    scapy_sendrecv.sendp = lambda pkt, **kwargs: None
    scapy_sendrecv.AsyncSniffer = FakeAsyncSniffer

    twisted_mod = types.ModuleType('twisted')
    twisted_internet = types.ModuleType('twisted.internet')
    twisted_internet.reactor = types.SimpleNamespace(running=False)
    twisted_internet.task = types.SimpleNamespace()
    twisted_internet.threads = types.SimpleNamespace()
    twisted_proto = types.ModuleType('twisted.internet.protocol')
    twisted_proto.DatagramProtocol = object

    sys.modules['scapy'] = scapy_mod
    sys.modules['scapy.all'] = scapy_all
    sys.modules['scapy.arch'] = scapy_arch
    sys.modules['scapy.layers'] = scapy_layers
    sys.modules['scapy.layers.dhcp6'] = scapy_dhcp6
    sys.modules['scapy.layers.inet6'] = scapy_inet6
    sys.modules['scapy.sendrecv'] = scapy_sendrecv
    sys.modules['twisted'] = twisted_mod
    sys.modules['twisted.internet'] = twisted_internet
    sys.modules['twisted.internet.protocol'] = twisted_proto
    return True


USING_STUBS = _install_stubs_if_needed()

from scapy.all import ARP, DNS, DNSQR, Ether, IP, IPv6, UDP  # noqa: E402
from scapy.layers.dhcp6 import (  # noqa: E402
    DHCP6_Renew,
    DHCP6_Request,
    DHCP6_Solicit,
    DHCP6OptClientFQDN,
    DHCP6OptClientId,
    DHCP6OptIA_NA,
    DHCP6OptIAAddress,
    DHCP6OptServerId,
    DUID_LL,
)
from mitm6 import mitm6  # noqa: E402


def make_config(
    domain=None,
    blocklist=None,
    host_allowlist=None,
    host_blocklist=None,
    ignore_nofqdn=False,
    localdomain=None,
    relay=None,
    ipv4='192.168.1.99',
    ipv6='fe80::9999',
    interface='eth0',
    mac='aa:bb:cc:dd:ee:ff',
    debug=False,
    verbose=False,
):
    args = argparse.Namespace(
        interface=interface,
        ipv4=ipv4,
        ipv6=ipv6,
        mac=mac,
        relay=relay,
        domain=domain or [],
        blocklist=blocklist or [],
        host_allowlist=host_allowlist or [],
        host_blocklist=host_blocklist or [],
        ignore_nofqdn=ignore_nofqdn,
        localdomain=localdomain,
        arp_cache='arp.cache',
        debug=debug,
        verbose=verbose,
    )
    cfg = mitm6.Config(args)
    mitm6.config = cfg
    return cfg


def build_dns_query(qname, src_ipv6=None, src_ipv4=None, src_mac='00:11:22:33:44:55', qtype=28, opcode=0, qclass=1):
    raw_name = qname if isinstance(qname, bytes) else qname.encode('utf-8')
    qd = DNSQR(qname=raw_name, qtype=qtype, qclass=qclass)
    pkt = Ether(src=src_mac, dst='aa:bb:cc:dd:ee:ff')
    if src_ipv6 is not None:
        pkt = pkt / IPv6(src=src_ipv6, dst='fe80::9999')
    else:
        pkt = pkt / IP(src=src_ipv4, dst='192.168.1.99')
    pkt = pkt / UDP(sport=55555, dport=53) / DNS(id=42, qr=0, opcode=opcode, qd=qd)
    return pkt


def build_dhcp6_solicit(src_ipv6, src_mac='00:11:22:33:44:55', fqdn=None, include_client_id=True, include_ia_na=True):
    pkt = Ether(src=src_mac, dst='33:33:00:01:00:02') / IPv6(src=src_ipv6, dst='ff02::1:2') / DHCP6_Solicit(trid=1234)
    if include_client_id:
        pkt = pkt / DHCP6OptClientId(duid=DUID_LL(lladdr=src_mac))
    if include_ia_na:
        pkt = pkt / DHCP6OptIA_NA(iaid=1, ianaopts=[])
    if fqdn is not None:
        pkt = pkt / DHCP6OptClientFQDN(fqdn=fqdn)
    return pkt


def build_dhcp6_request(
    src_ipv6,
    assigned_ipv6,
    server_duid,
    src_mac='00:11:22:33:44:55',
    fqdn=None,
    include_server_id=True,
    include_ia_addr=True,
    msg_cls=DHCP6_Request,
):
    pkt = Ether(src=src_mac, dst='33:33:00:01:00:02') / IPv6(src=src_ipv6, dst='ff02::1:2') / msg_cls(trid=1235)
    pkt = pkt / DHCP6OptClientId(duid=DUID_LL(lladdr=src_mac))
    if include_server_id:
        pkt = pkt / DHCP6OptServerId(duid=server_duid)
    if include_ia_addr:
        opt = DHCP6OptIAAddress(addr=assigned_ipv6, preflft=300, validlft=300)
        if USING_STUBS:
            pkt = pkt / opt / DHCP6OptIA_NA(iaid=1, ianaopts=[opt])
        else:
            pkt = pkt / DHCP6OptIA_NA(iaid=1, ianaopts=[opt])
    else:
        pkt = pkt / DHCP6OptIA_NA(iaid=1, ianaopts=[])
    if fqdn is not None:
        pkt = pkt / DHCP6OptClientFQDN(fqdn=fqdn)
    return pkt


class TestMitm6(unittest.TestCase):
    def setUp(self):
        self.sent_packets = []
        self._orig_sendp = mitm6.sendp
        mitm6.sendp = lambda pkt, **kwargs: self.sent_packets.append((pkt, kwargs))
        mitm6.pcdict.clear()
        mitm6.arptable.clear()

    def tearDown(self):
        mitm6.sendp = self._orig_sendp
        mitm6.pcdict.clear()
        mitm6.arptable.clear()

    # --- Category 1: Packet Parsing, Layer Safety, and Autodiscovery ---

    def test_get_fqdn_handles_bytes_str_empty_and_missing(self):
        pkt_bytes = build_dhcp6_solicit('fe80::1', fqdn=b'win10.corp.local.')
        self.assertEqual(mitm6.get_fqdn(pkt_bytes), 'win10.corp.local')

        pkt_str = build_dhcp6_solicit('fe80::1', fqdn='win11.corp.local.')
        self.assertEqual(mitm6.get_fqdn(pkt_str), 'win11.corp.local')

        pkt_empty = build_dhcp6_solicit('fe80::1', fqdn=b'')
        self.assertEqual(mitm6.get_fqdn(pkt_empty), '')

        pkt_none = build_dhcp6_solicit('fe80::1', fqdn=None)
        self.assertEqual(mitm6.get_fqdn(pkt_none), '')

    def test_malformed_dhcpv6_packets_do_not_crash(self):
        cfg = make_config(domain=['corp.local'])
        # Solicit missing ClientId or IA_NA
        mitm6.parsepacket(build_dhcp6_solicit('fe80::10', include_client_id=False))
        mitm6.parsepacket(build_dhcp6_solicit('fe80::10', include_ia_na=False))
        self.assertEqual(len(self.sent_packets), 0)

        # Request missing DHCP6OptServerId
        mitm6.parsepacket(build_dhcp6_request('fe80::10', 'fe80::1:1', cfg.selfduid, include_server_id=False))
        self.assertEqual(len(self.sent_packets), 0)

        # Request & Renew missing DHCP6OptIAAddress (previously crashed accessing ianaopts[0].addr)
        mitm6.parsepacket(build_dhcp6_request('fe80::10', 'fe80::1:1', cfg.selfduid, include_ia_addr=False))
        mitm6.parsepacket(build_dhcp6_request('fe80::10', 'fe80::1:1', cfg.selfduid, include_ia_addr=False, msg_cls=DHCP6_Renew))
        self.assertEqual(len(self.sent_packets), 0)

    def test_generated_dhcpv6_address_uses_valid_hex_groups(self):
        cfg = make_config(domain=['corp.local'])
        cfg.ipv6noaddr = 0xABCD
        cfg.ipv6noaddrc = 10000  # 10000 decimal would be 5 digits ('10000'), invalid IPv6 hextet; hex is '2710'
        mitm6.parsepacket(build_dhcp6_solicit('fe80::20', fqdn='pc.corp.local.'))
        self.assertEqual(len(self.sent_packets), 1)
        assigned = self.sent_packets[0][0][DHCP6OptIA_NA].ianaopts[0].addr
        self.assertEqual(assigned, 'fe80::abcd:2710')
        self.assertIsNotNone(mitm6.parse_ipv6_address(assigned))

    def test_malformed_dns_and_ipv6_only_interface_safety(self):
        # IPv6-only config (no IPv4 address on interface)
        orig_get_if_addr = mitm6.get_if_addr
        try:
            mitm6.get_if_addr = lambda iface: '0.0.0.0'
            cfg = make_config(domain=['corp.local'], ipv4=None, relay='dc01.corp.local')
            self.assertIsNone(cfg.selfipv4)
        finally:
            mitm6.get_if_addr = orig_get_if_addr

        # DNS packet with qd=None
        empty_dns = Ether(src='00:11:22:33:44:55', dst='aa:bb:cc:dd:ee:ff') / IPv6(src='fe80::2', dst='fe80::9999') / UDP(sport=1234, dport=53) / DNS(id=1, qr=0, qd=None)
        mitm6.parsepacket(empty_dns)
        self.assertEqual(len(self.sent_packets), 0)

        # Non-UTF-8 bytes in qname should not raise UnicodeDecodeError
        mitm6.parsepacket(build_dns_query(b'\xffwpad.corp.local.', src_ipv6='fe80::2', qtype=28))
        self.assertEqual(len(self.sent_packets), 1)

        # A query when selfipv4 is None -> safely ignored instead of sending None rdata
        self.sent_packets.clear()
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv6='fe80::2', qtype=1))
        self.assertEqual(len(self.sent_packets), 0)

        # SOA query passes iface=config.default_if to sendp even on IPv6-only interface
        mitm6.parsepacket(build_dns_query('corp.local.', src_ipv6='fe80::2', qtype=6))
        self.assertEqual(len(self.sent_packets), 1)
        self.assertEqual(self.sent_packets[0][1].get('iface'), 'eth0')

    def test_interface_autodiscovery_helpers(self):
        orig_get_if_addr = mitm6.get_if_addr
        orig_in6 = mitm6.in6_getifaddr
        try:
            mitm6.get_if_addr = lambda iface: '0.0.0.0'
            self.assertIsNone(mitm6.discover_ipv4_address('eth0'))

            mitm6.in6_getifaddr = lambda: [
                ('2001:db8::1', 0x00, 'eth0'),
                ('fe80::1234%eth0', 0x20, 'eth0'),
            ]
            self.assertEqual(mitm6.discover_ipv6_link_local('eth0'), 'fe80::1234')
        finally:
            mitm6.get_if_addr = orig_get_if_addr
            mitm6.in6_getifaddr = orig_in6

    # --- Category 2: ARP Cache & Shutdown Resource Management ---

    def test_arp_cache_load_corrupt_and_atomic_save(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, 'arp.cache')
            # Corrupted JSON does not crash
            with open(cache_path, 'w', encoding='utf-8') as f:
                f.write('{corrupt json')
            self.assertEqual(mitm6.load_arp_cache(cache_path), {})

            # Non-dict JSON does not crash
            with open(cache_path, 'w', encoding='utf-8') as f:
                json.dump(['not', 'a', 'dict'], f)
            self.assertEqual(mitm6.load_arp_cache(cache_path), {})

            # Atomic save and reload round-trip
            mitm6.arptable['00:11:22:33:44:55'] = '192.168.1.50'
            fake_sniffer = types.SimpleNamespace(running=True, stopped=False)
            fake_sniffer.stop = lambda join=True: setattr(fake_sniffer, 'stopped', True)

            mitm6.shutdownnotice(sniffer=fake_sniffer, arp_cache_path=cache_path)
            self.assertTrue(fake_sniffer.stopped)
            self.assertEqual(mitm6.load_arp_cache(cache_path), {'00:11:22:33:44:55': '192.168.1.50'})

    # --- Category 3: IPv6, IPv4, CIDR, Label-Boundary & Wildcard Filtering ---

    def test_ipv6_and_ipv4_parsing_normalization(self):
        n6 = mitm6.parse_ipv6_network('[FE80:0000::0200:5EFF:FE00:5301%en0]/64')
        self.assertEqual(n6, ipaddress.IPv6Network('fe80::/64'))
        self.assertEqual(mitm6.format_ip_net(n6), 'fe80::/64')

        n6_single = mitm6.parse_ipv6_network('FE80::0001%12')
        self.assertEqual(mitm6.format_ip_net(n6_single), 'fe80::1')

        n4 = mitm6.parse_ipv4_network('192.168.1.42/24')
        self.assertEqual(n4, ipaddress.IPv4Network('192.168.1.0/24'))
        self.assertEqual(mitm6.format_ip_net(n4), '192.168.1.0/24')

        n4_single = mitm6.parse_ipv4_network('10.0.0.5')
        self.assertEqual(mitm6.format_ip_net(n4_single), '10.0.0.5')

        domains, v4_nets, v6_nets = mitm6.parse_filter_list(['corp.local', '192.168.1.0/24', 'fe80::1'])
        self.assertEqual(domains, ['corp.local'])
        self.assertEqual(v4_nets, [ipaddress.IPv4Network('192.168.1.0/24')])
        self.assertEqual(v6_nets, [ipaddress.IPv6Network('fe80::1/128')])

    def test_label_boundary_and_wildcard_domain_matching(self):
        # Multi-label domain matches exact and subdomains, NOT partial label suffixes/prefixes
        self.assertTrue(mitm6.matches_domain('corp.com.', 'corp.com'))
        self.assertTrue(mitm6.matches_domain('wpad.corp.com.', 'corp.com'))
        self.assertTrue(mitm6.matches_domain('a.b.corp.com.', 'corp.com'))
        self.assertFalse(mitm6.matches_domain('notcorp.com.', 'corp.com'))
        self.assertFalse(mitm6.matches_domain('corp.com.other.net.', 'corp.com'))
        self.assertFalse(mitm6.matches_domain('corp.company.com.', 'corp.com'))

        # Single-label entry matches full label anywhere, NOT partial substrings of a label
        self.assertTrue(mitm6.matches_domain('wpad', 'wpad'))
        self.assertTrue(mitm6.matches_domain('wpad.corp.com.', 'wpad'))
        self.assertFalse(mitm6.matches_domain('mywpad.corp.com.', 'wpad'))
        self.assertFalse(mitm6.matches_domain('dc010.corp.com.', 'dc01'))

        # Wildcards
        self.assertTrue(mitm6.matches_domain('dc01.corp.com.', 'dc*'))
        self.assertFalse(mitm6.matches_domain('mydc01.corp.com.', 'dc*'))
        self.assertTrue(mitm6.matches_domain('dc02.corp.com.', 'dc*.corp.com'))
        self.assertFalse(mitm6.matches_domain('dc02.corp.com.evil.net.', 'dc*.corp.com'))
        self.assertTrue(mitm6.matches_domain('a.b.corp.com.', '*.corp.com'))
        self.assertFalse(mitm6.matches_domain('corp.com.', '*.corp.com'))

        # Wildcard in -d is not advertised as literal localdomain
        cfg = make_config(domain=['*.corp.com'])
        self.assertIsNone(cfg.localdomain)

    def test_ipv6_blocklist_and_dhcpv6_assigned_address_linking(self):
        cfg = make_config(domain=['corp.local'], blocklist=['FE80::AAAA:1%eth0'])
        mitm6.parsepacket(build_dhcp6_solicit('fe80::aaaa:1', src_mac='00:aa:bb:cc:dd:01', fqdn='win10.corp.local.'))
        self.assertEqual(len(self.sent_packets), 1)
        assigned_addr = self.sent_packets[0][0][DHCP6OptIA_NA].ianaopts[0].addr

        mitm6.parsepacket(
            build_dhcp6_request('fe80::aaaa:1', assigned_addr, cfg.selfduid, src_mac='00:aa:bb:cc:dd:01', fqdn='win10.corp.local.')
        )
        self.assertEqual(len(self.sent_packets), 2)

        # Client sends DNS query from newly assigned IAAddress -> still blocked via target IPv6 link
        self.sent_packets.clear()
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv6=assigned_addr, src_mac='00:aa:bb:cc:dd:01'))
        self.assertEqual(len(self.sent_packets), 0)

    def test_ipv4_blocklist_and_allowlist_across_dhcpv6_and_dns(self):
        # ARP maps 00:11:22:33:44:10 -> 192.168.1.10 (blocklisted) and 00:11:22:33:44:20 -> 192.168.1.20 (allowed)
        arp_pkt1 = Ether(src='00:11:22:33:44:10', dst='ff:ff:ff:ff:ff:ff') / ARP(op=2, hwsrc='00:11:22:33:44:10', psrc='192.168.1.10')
        arp_pkt2 = Ether(src='00:11:22:33:44:20', dst='ff:ff:ff:ff:ff:ff') / ARP(op=2, hwsrc='00:11:22:33:44:20', psrc='192.168.1.20')

        make_config(
            domain=['corp.local'],
            host_allowlist=['192.168.1.0/24'],
            host_blocklist=['192.168.1.10'],
        )
        mitm6.parsepacket(arp_pkt1)
        mitm6.parsepacket(arp_pkt2)

        # Blocklisted IPv4 host blocked on DHCPv6 and IPv6/IPv4 DNS
        mitm6.parsepacket(build_dhcp6_solicit('fe80::10', src_mac='00:11:22:33:44:10'))
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv6='fe80::10', src_mac='00:11:22:33:44:10'))
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv4='192.168.1.10', src_mac='00:11:22:33:44:10', qtype=1))
        self.assertEqual(len(self.sent_packets), 0)

        # Allowed IPv4 subnet host succeeds on DHCPv6 and DNS
        mitm6.parsepacket(build_dhcp6_solicit('fe80::20', src_mac='00:11:22:33:44:20'))
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv6='fe80::20', src_mac='00:11:22:33:44:20'))
        self.assertEqual(len(self.sent_packets), 2)

        # in-addr.arpa query referencing blocklisted IPv4 is blocked
        self.sent_packets.clear()
        make_config(domain=[], blocklist=['192.168.1.10'])
        mitm6.parsepacket(build_dns_query('10.1.168.192.in-addr.arpa.', src_ipv6='fe80::99', qtype=1))
        self.assertEqual(len(self.sent_packets), 0)

    def test_host_ipv6_allowlist_and_blocklist_precedence(self):
        make_config(domain=['corp.local'], host_allowlist=['fe80::/64'], host_blocklist=['fe80::1'])
        mitm6.parsepacket(build_dhcp6_solicit('2001:db8::5', src_mac='00:00:00:00:00:01'))
        mitm6.parsepacket(build_dhcp6_solicit('fe80::1', src_mac='00:00:00:00:00:02'))
        self.assertEqual(len(self.sent_packets), 0)

        mitm6.parsepacket(build_dhcp6_solicit('fe80::2', src_mac='00:00:00:00:00:03'))
        mitm6.parsepacket(build_dns_query('wpad.corp.local.', src_ipv6='fe80::2', src_mac='00:00:00:00:00:03'))
        self.assertEqual(len(self.sent_packets), 2)

    def test_ipv6_literal_and_ip6_arpa_queries_blocked(self):
        make_config(domain=[], blocklist=['fe80::200:5eff:fe00:5301'])
        mitm6.parsepacket(build_dns_query('fe80--200-5eff-fe00-5301s12.ipv6-literal.net.', src_ipv6='fe80::99', qtype=1))
        rev_name = ipaddress.IPv6Address('fe80::200:5eff:fe00:5301').reverse_pointer + '.'
        mitm6.parsepacket(build_dns_query(rev_name, src_ipv6='fe80::99', qtype=28))
        self.assertEqual(len(self.sent_packets), 0)

        mitm6.parsepacket(build_dns_query('fe80--200-5eff-fe00-9999.ipv6-literal.net.', src_ipv6='fe80::99', qtype=1))
        self.assertEqual(len(self.sent_packets), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
