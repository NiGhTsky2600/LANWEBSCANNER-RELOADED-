import ipaddress

from modules import lan_scanner

IPCONFIG_EN = """Windows IP Configuration

Ethernet adapter Ethernet0:

   Connection-specific DNS Suffix  . : example.net
   IPv4 Address. . . . . . . . . . . : 192.168.1.100
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
"""

IPCONFIG_FR = """Configuration IP de Windows

Carte Ethernet Ethernet0 :

   Suffixe DNS propre a la connexion . . . : exemple.fr
   Adresse IPv4. . . . . . . . . . . : 192.168.1.100
   Masque de sous-reseau. . . . . . . . . : 255.255.255.0
   Passerelle par defaut. . . . . . . . . : 192.168.1.1
"""

IPCONFIG_DE = """Ethernet-Adapter Ethernet0:

   Verbindungsspezifisches DNS-Suffix: beispiel.de
   IPv4-Adresse. . . . . . . . . . . : 192.168.1.100
   Subnetzmaske. . . . . . . . . . . : 255.255.255.0
   Standardgateway. . . . . . . . . . : 192.168.1.1
"""

IPCONFIG_BIG = """Ethernet adapter Ethernet0:

   IPv4 Address. . . . . . . . . . . : 10.20.30.40
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
   Default Gateway . . . . . . . . . : 10.20.0.1
"""

FIB_TRIE = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 0 0 0
  +-- 192.168.0.0/16 2 0 2
     |-- 192.168.0.0
        /16 0 0 2
  +-- 192.168.8.0/24 2 0 2
     |-- 192.168.8.0
        /24 0 0 1
     |-- 192.168.8.50
        /32 1 0 0
Local:
  +-- 192.168.0.0/16 2 0 2
     |-- 192.168.8.50
        /32 1 0 0
"""

IFCONFIG_MAC = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 3c:22:fb:59:39:b8
	inet 192.168.1.100 netmask 0xffffff00 broadcast 192.168.1.255
	inet6 fe80::1%en0 prefixlen 64 scopeid 0x4
"""


class TestNetmaskHelpers:
    def test_netmask_to_prefix(self):
        assert lan_scanner.netmask_to_prefix("255.255.255.0") == 24
        assert lan_scanner.netmask_to_prefix("255.255.0.0") == 16
        assert lan_scanner.netmask_to_prefix("255.255.255.252") == 30
        assert lan_scanner.netmask_to_prefix("255.255.255.255") == 32

    def test_is_netmask(self):
        assert lan_scanner._is_netmask("255.255.255.0")
        assert lan_scanner._is_netmask("255.255.0.0")
        assert not lan_scanner._is_netmask("255.0.255.0")
        assert not lan_scanner._is_netmask("192.168.1.1")
        assert not lan_scanner._is_netmask("300.0.0.0")
        assert not lan_scanner._is_netmask("garbage")


class TestIpconfigParser:
    def test_english(self):
        assert lan_scanner.parse_ipconfig_for_netmask(
            IPCONFIG_EN, "192.168.1.100"
        ) == "255.255.255.0"

    def test_localized_french(self):
        assert lan_scanner.parse_ipconfig_for_netmask(
            IPCONFIG_FR, "192.168.1.100"
        ) == "255.255.255.0"

    def test_localized_german(self):
        assert lan_scanner.parse_ipconfig_for_netmask(
            IPCONFIG_DE, "192.168.1.100"
        ) == "255.255.255.0"

    def test_larger_subnet_detected(self):
        assert lan_scanner.parse_ipconfig_for_netmask(
            IPCONFIG_BIG, "10.20.30.40"
        ) == "255.255.0.0"

    def test_returns_none_when_ip_missing(self):
        assert lan_scanner.parse_ipconfig_for_netmask(IPCONFIG_EN, "10.0.0.99") is None


class TestFibTrieParser:
    def test_finds_most_specific_containing_subnet(self):
        assert lan_scanner.parse_fib_trie_prefix(
            FIB_TRIE, "192.168.8.50"
        ) == "255.255.255.0"

    def test_ignores_host_only_routes(self):
        assert lan_scanner.parse_fib_trie_prefix(FIB_TRIE, "192.168.5.5") == "255.255.0.0"

    def test_default_route_is_fallback_for_foreign_ips(self):
        assert lan_scanner.parse_fib_trie_prefix(FIB_TRIE, "8.8.8.8") == "0.0.0.0"

    def test_returns_none_when_route_is_local_only(self):
        local_only = """Main:
  +-- 192.168.0.0/16 2 0 2
     |-- 192.168.0.0
        /16 0 0 2
  +-- 192.168.8.0/24 2 0 2
     |-- 192.168.8.0
        /24 0 0 1
     |-- 192.168.8.50
        /32 1 0 0
"""
        assert lan_scanner.parse_fib_trie_prefix(local_only, "203.0.113.7") is None


class TestIfconfigParser:
    def test_macos_hex_netmask(self):
        assert lan_scanner.parse_ifconfig_netmask(
            IFCONFIG_MAC, "192.168.1.100"
        ) == "255.255.255.0"

    def test_returns_none_when_no_netmask(self):
        text = "lo0: flags=8049\n\tinet 127.0.0.1 loopback\n"
        assert lan_scanner.parse_ifconfig_netmask(text, "127.0.0.1") is None


class TestLocalIp:
    def test_get_local_ip_fallback_to_loopback(self, monkeypatch):
        class BrokenSocket:
            def connect(self, addr):
                raise OSError("offline")

        monkeypatch.setattr(lan_scanner.socket, "socket", lambda *a, **k: BrokenSocket())
        assert lan_scanner.get_local_ip() == "127.0.0.1"


class TestDetectNetwork:
    def test_falls_back_to_slash_24(self, monkeypatch):
        monkeypatch.setattr(lan_scanner.platform, "system", lambda: "plan9")
        network = lan_scanner.detect_network("192.168.5.10")
        assert network == ipaddress.ip_network("192.168.5.0/24")

    def test_windows_ipconfig_path(self, monkeypatch):
        class FakeResult:
            stdout = IPCONFIG_BIG

        monkeypatch.setattr(lan_scanner.platform, "system", lambda: "windows")
        monkeypatch.setattr(
            lan_scanner.subprocess, "run", lambda *a, **k: FakeResult()
        )
        network = lan_scanner.detect_network("10.20.30.40")
        assert network == ipaddress.ip_network("10.20.0.0/16")

    def test_get_local_network_fallback(self, monkeypatch):
        class BrokenSocket:
            def connect(self, addr):
                raise OSError("offline")

        monkeypatch.setattr(lan_scanner.socket, "socket", lambda *a, **k: BrokenSocket())
        monkeypatch.setattr(lan_scanner.platform, "system", lambda: "plan9")
        local_ip, network = lan_scanner.get_local_network()
        assert local_ip == "127.0.0.1"
        assert network == ipaddress.ip_network("127.0.0.0/24")


class TestDiscover:
    def test_uses_arp_when_successful(self, monkeypatch):
        arp_results = [{"ip": "192.168.1.1", "mac": "00:11:22:33:44:55"}]
        ping_calls = []

        monkeypatch.setattr(lan_scanner, "arp_scan", lambda network: arp_results)
        monkeypatch.setattr(lan_scanner, "ping_sweep", lambda network: ping_calls.append("ping"))

        results = lan_scanner.discover(ipaddress.ip_network("192.168.1.0/24"))
        assert results == arp_results
        assert ping_calls == []

    def test_falls_back_to_ping_on_permission_error(self, monkeypatch):
        def raise_perm(network):
            raise PermissionError("no admin")

        ping_results = [{"ip": "192.168.1.5", "mac": "N/A"}]
        monkeypatch.setattr(lan_scanner, "arp_scan", raise_perm)
        monkeypatch.setattr(lan_scanner, "ping_sweep", lambda network: ping_results)

        results = lan_scanner.discover(ipaddress.ip_network("192.168.1.0/24"))
        assert results == ping_results

    def test_falls_back_to_ping_on_empty_arp(self, monkeypatch):
        ping_results = [{"ip": "192.168.1.9", "mac": "N/A"}]
        monkeypatch.setattr(lan_scanner, "arp_scan", lambda network: [])
        monkeypatch.setattr(lan_scanner, "ping_sweep", lambda network: ping_results)

        results = lan_scanner.discover(ipaddress.ip_network("192.168.1.0/24"))
        assert results == ping_results


class TestPingSweep:
    def test_only_returns_responding_hosts_sorted(self, monkeypatch):
        def fake_ping(ip):
            return ip == "192.168.1.2"

        monkeypatch.setattr(lan_scanner, "_ping_host", fake_ping)
        results = lan_scanner.ping_sweep(ipaddress.ip_network("192.168.1.0/30"))
        assert results == [{"ip": "192.168.1.2", "mac": "N/A"}]