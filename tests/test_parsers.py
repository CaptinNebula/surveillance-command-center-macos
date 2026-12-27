"""Each system prints network information differently. These samples cover all three."""

import pytest

import netutils

MAC = "00:1A:2B:3C:4D:5E"


@pytest.mark.parametrize(
    "text",
    [
        "192.168.1.1 dev eth0 lladdr 00:1a:2b:3c:4d:5e REACHABLE",
        "? (192.168.1.1) at 0:1a:2b:3c:4d:5e on en0 ifscope [ethernet]",
        "\nInterface: 192.168.1.10 --- 0x5\n  Internet Address      Physical Address      Type\n"
        "  192.168.1.1           00-1a-2b-3c-4d-5e     dynamic\n"
        "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
        "  224.0.0.22            01-00-5e-00-00-16     static\n",
    ],
    ids=["linux", "macos", "windows"],
)
def test_arp(text):
    assert netutils.parse_arp_text(text) == {"192.168.1.1": MAC}


@pytest.mark.parametrize(
    "text",
    [
        "fe80::1 dev eth0 lladdr 00:1a:2b:3c:4d:5e router REACHABLE",
        "Neighbor   Linklayer Address  Netif Expire\nfe80::1%en0  0:1a:2b:3c:4d:5e  en0 23h59m",
        "Internet Address      Physical Address   Type\n-----\nfe80::1     00-1a-2b-3c-4d-5e  Reachable (Router)\n"
        "ff02::1     33-33-00-00-00-01  Permanent",
    ],
    ids=["linux", "macos", "windows"],
)
def test_ipv6_neighbours(text):
    assert netutils.parse_ndp_text(text) == [{"ip": "fe80::1", "mac": MAC}]


@pytest.mark.parametrize(
    "text",
    [
        "default via 192.168.1.1 dev eth0 proto dhcp metric 100",
        "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0",
        "Active Routes:\nNetwork Destination  Netmask  Gateway  Interface  Metric\n"
        "  0.0.0.0  0.0.0.0  10.8.0.1  10.8.0.2  50\n  0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.10  25\n"
        "  0.0.0.0  0.0.0.0  On-link  10.9.0.2  5",
    ],
    ids=["linux", "macos", "windows"],
)
def test_gateway(text):
    assert netutils.parse_gateway(text) == "192.168.1.1"


def test_gateway_missing():
    assert netutils.parse_gateway("default dev ppp0 scope link") is None
    assert netutils.parse_gateway("") is None


NETSH = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : Cafe: Free
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 00:1a:2b:3c:4d:5e
         Signal             : 40%
         Radio type         : 802.11ax
         Band               : 2.4 GHz
         Channel            : 6
         Bss Load:
             Connected Stations:         3
             Channel Utilization:        25 (9 %)

SSID 2 :
    Netzwerktyp             : Infrastruktur
    Authentifizierung       : WPA2-Personal
    Verschluesselung        : CCMP
    BSSID 1                 : 00:1a:2b:3c:4d:5f
         Signal             : 91%
         Funktyp            : 802.11ac
         Band               : 5 GHz
         Kanal              : 36
"""


def test_windows_wifi_in_english_and_translated():
    hidden, cafe = netutils.parse_netsh_wifi(NETSH)
    assert cafe == {"ssid": "Cafe: Free", "bssid": MAC, "signal": 40, "freq": "2.4 GHz", "security": "Open", "channel": "6"}
    assert (hidden["ssid"], hidden["signal"], hidden["channel"], hidden["security"]) == ("Hidden", 91, "36", "WPA2-Personal")


def test_linux_wifi_line():
    assert netutils._split_nmcli(r"My\: Net:00\:1A\:2B\:3C\:4D\:5E:90") == ["My: Net", MAC, "90"]
