# mitm6
![Python 3 compatible](https://img.shields.io/badge/python-3.7%2B-blue.svg)
![PyPI version](https://img.shields.io/pypi/v/mitm6.svg)
![License: GPLv2](https://img.shields.io/pypi/l/mitm6.svg)

mitm6 is a pentesting tool that exploits the default configuration of Windows to take over the default DNS server. It does this by replying to DHCPv6 messages, providing victims with a link-local IPv6 address and setting the attackers host as default DNS server. As DNS server, mitm6 will selectively reply to DNS queries of the attackers choosing and redirect the victims traffic to the attacker machine instead of the legitimate server. For a full explanation of the attack, see our [blog about mitm6](https://blog.fox-it.com/2018/01/11/mitm6-compromising-ipv4-networks-via-ipv6/). Mitm6 is designed to work together with [ntlmrelayx from impacket](https://github.com/CoreSecurity/impacket) for WPAD spoofing and credential relaying.

## About this fork
This fork of [dirkjanm/mitm6](https://github.com/dirkjanm/mitm6) includes several bug fixes and practical improvements:

- **IPv4 and IPv6 filtering**: Allowlists and blocklists (`-d`, `-b`, `-ha`, `-hb`) now accept single IPv4/IPv6 addresses and CIDR subnets (such as `fe80::1`, `fe80::/64`, or `192.168.1.0/24`) alongside hostnames and domains.
- **Safer domain matching**: Domain and hostname filters now match on DNS label boundaries and support `*`/`?` wildcards, so `corp.com` no longer accidentally matches `notcorp.com`, while patterns like `dc*` and `*.corp.com` work as expected.
- **More reliable packet handling**: Fixed crashes caused by incomplete or malformed DHCPv6/DNS packets, `bytes` hostnames in Python 3, IPv6-only interfaces, and missing interface bindings on `SOA` replies.
- **Cleaner runtime and shutdown**: Disabled Scapy's packet history buffering (`store=0`) to avoid high memory usage on long runs, made Ctrl+C exit immediately instead of waiting for another packet, and hardened `arp.cache` handling (`--arp-cache`).
- **Simpler installation on modern Python**: Removed legacy Python 2 code and the unmaintained `netifaces` dependency so `mitm6` installs cleanly on current Python 3 releases, backed by an automated test suite.

## Dependencies and installation
mitm6 requires Python 3.7+. You can install the requirements with `pip install -r requirements.txt`. mitm6 uses the following packages:
- Scapy
- Twisted

You can install the latest release from PyPI with `pip install mitm6`, or the latest version from source with `pip install .` after cloning this git repository.

## Usage
After installation, mitm6 will be available as a command line program called `mitm6`. Since it uses raw packet capture with Scapy, it should be run as root. mitm6 should detect your network settings by default and use your primary interface for its spoofing. The only option you will probably need to specify is the AD `domain` that you are spoofing. For advanced tuning, the following options are available:

```
usage: mitm6 [-h] [-i INTERFACE] [-l LOCALDOMAIN] [-4 ADDRESS] [-6 ADDRESS] [-m ADDRESS] [-a] [-r TARGET] [--arp-cache FILE] [-v] [--debug]
             [-d DOMAIN] [-b DOMAIN] [-hw DOMAIN] [-hb DOMAIN] [--ignore-nofqdn]

mitm6 - pwning IPv4 via IPv6
For help or reporting issues, visit https://github.com/dirkjanm/mitm6

optional arguments:
  -h, --help            show this help message and exit
  -i INTERFACE, --interface INTERFACE
                        Interface to use (default: autodetect)
  -l LOCALDOMAIN, --localdomain LOCALDOMAIN
                        Domain name to use as DNS search domain (default: use first DNS domain)
  -4 ADDRESS, --ipv4 ADDRESS
                        IPv4 address to send packets from (default: autodetect)
  -6 ADDRESS, --ipv6 ADDRESS
                        IPv6 link-local address to send packets from (default: autodetect)
  -m ADDRESS, --mac ADDRESS
                        Custom mac address - probably breaks stuff (default: mac of selected interface)
  -a, --no-ra           Do not advertise ourselves (useful for networks which detect rogue Router Advertisements)
  -r TARGET, --relay TARGET
                        Authentication relay target, will be used as fake DNS server hostname to trigger Kerberos auth
  --arp-cache FILE      Path to ARP cache JSON file (default: arp.cache)
  -v, --verbose         Show verbose information
  --debug               Show debug information

Filtering options:
  -d DOMAIN, --domain DOMAIN
                        Domain name or IPv4/IPv6 address/subnet to filter DNS queries on (Allowlist principle, multiple can be specified.)
  -b DOMAIN, --blocklist DOMAIN, --blacklist DOMAIN
                        Domain name or IPv4/IPv6 address/subnet to filter DNS queries on (Blocklist principle, multiple can be specified.)
  -hw DOMAIN, -ha DOMAIN, --host-allowlist DOMAIN, --host-whitelist DOMAIN
                        Hostname (FQDN) or IPv4/IPv6 address/subnet to filter DHCPv6 and DNS queries on (Allowlist principle, multiple can be specified.)
  -hb DOMAIN, --host-blocklist DOMAIN, --host-blacklist DOMAIN
                        Hostname (FQDN) or IPv4/IPv6 address/subnet to filter DHCPv6 and DNS queries on (Blocklist principle, multiple can be specified.)
  --ignore-nofqdn       Ignore DHCPv6 queries that do not contain the Fully Qualified Domain Name (FQDN) option.
```

You can manually override most of the autodetect options (though overriding the MAC address will break things). If the network has some hardware which blocks or detects rogue Router Advertisement messages, you can add the `--no-ra` flag to not broadcast those. Router Advertisements are not needed for mitm6 to work since it relies mainly on DHCPv6 messages.

### Filtering options
Several filtering options are available to select which hosts you want to attack and spoof. First there are the `--host-allowlist` and `--host-blocklist` options (or `-hw`/`-ha` and `-hb` for short), which take a domain/hostname pattern or an IPv4/IPv6 address/CIDR subnet as argument. Incoming DHCPv6 and DNS requests will be filtered against this list based on the client's DHCPv6 FQDN option and IPv4/IPv6 addresses.
The same applies for DNS requests, for this the `--domain` option (or `-d`) is available, where you can supply which domain(s) or client IPv4/IPv6 address(es)/subnet(s) you want to spoof. Blocking specific domains or client IPv4/IPv6 addresses/subnets is also possible with `--blocklist`/`-b`. Both parameters can be specified multiple times to include/block multiple entries (for example `-d domain.local -d otherdomain.local -b somehost.domain.local -b fe80::1 -b 192.168.1.10`).

For domain and hostname filtering, case-insensitive DNS label-boundary matching is performed (with `*` and `?` wildcard support, e.g. `dc*` or `*.corpdomain.com`). A multi-label domain like `corpdomain.com` matches `corpdomain.com` and `wpad.corpdomain.com` without matching unrelated domains such as `notcorpdomain.com`, while a single-label entry like `wpad` matches `wpad` and `wpad.corpdomain.com`. For IPv4 and IPv6 addresses and CIDR subnets (such as `192.168.1.0/24`, `fe80::1`, or `fe80::/64`), canonical network matching is used so compressed, uncompressed, and scoped (`%iface`) forms match reliably. If you want more specific filtering, use both the allowlist and blocklist options, since the blocklist takes precedence over the allowlist.
By default the first non-wildcard domain specified will be used as the DNS search domain, if you explicitly want to specify this domain yourself use the `--localdomain` option.

## About network impact and restoring the network
mitm6 is designed as a penetration testing tool and should thus impact the network as little as possible. This is the main reason mitm6 doesn't implement a full machine-in-the-middle attack currently, like we see in for example the SLAAC attack.
To further minimize the impact, the IP addresses assigned have low time-to-live (TTL) values. The lease will expire within 5 minutes when mitm6 is stopped, which will remove the DNS server from the victims configuration.
To prevent DNS replies getting cached, all replies are sent with a TTL of 100 seconds, which makes sure the cache is cleared within minutes after the tool exits.

## Usage with ntlmrelayx
mitm6 is designed to be used with ntlmrelayx. You should run the tools next to each other, in this scenario mitm6 will spoof the DNS, causing victims to connect to ntlmrelayx for HTTP and SMB connections. For this you have to make sure to run ntlmrelayx with the `-6` option, which will make it listen on both IPv4 and IPv6. To obtain credentials for WPAD, specify the WPAD hostname to spoof with `-wh HOSTNAME` (any non-existing hostname in the local domain will work since mitm6 is the DNS server). Optionally you can also use the `-wa N` parameter with a number of attempts to prompt for authentication for the WPAD file itself in case you suspect victims do not have the MS16-077 patch applied.

## Usage with krbrelayx
You can also use mitm6 to relay Kerberos authentication, especially via DNS. To do this, use the `--relay` parameter and specify a host that you want to relay to. This host will be impersonated, and mitm6 will try to convince your victims to send authenticated dynamic updates using Kerberos authentication to krbrelayx. More info about this attack is available on the following blog: <https://dirkjanm.io/relaying-kerberos-over-dns-with-krbrelayx-and-mitm6/>

## Detection
The Fox-IT Security Research Team team has released Snort and Suricata signatures to detect rogue DHCPv6 traffic and WPAD replies over IPv6. The signatures are available here: https://gist.github.com/fox-srt/98f29051fe56a1695de8e914c4a2373f
