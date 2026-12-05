"""A netblock scan leaves out the network and broadcast addresses: they are not hosts."""
import pytest

from modules.sfp_nmap import sfp_nmap


def _cmd(target, netblock=True):
    mod = sfp_nmap.__new__(sfp_nmap)
    mod.opts = dict(sfp_nmap.opts)
    mod._is_root = False
    return mod._build_nmap_cmd(target, netblock=netblock)


def test_a_slash_24_excludes_its_network_and_broadcast_addresses():
    cmd = _cmd("10.20.30.0/24")
    i = cmd.index("--exclude")
    assert cmd[i + 1] == "10.20.30.0,10.20.30.255"
    assert cmd[-1] == "10.20.30.0/24"          # the target is still the whole block


@pytest.mark.parametrize("cidr,expected", [
    ("10.20.30.0/24", ["10.20.30.0", "10.20.30.255"]),
    ("10.20.30.64/26", ["10.20.30.64", "10.20.30.127"]),
    ("10.20.30.4/30", ["10.20.30.4", "10.20.30.7"]),
    ("10.20.30.4/31", []),                      # point-to-point: both addresses are hosts
    ("10.20.30.5/32", []),
    ("2001:db8::/64", []),                      # IPv6 has no broadcast address
    ("not a network", []),
])
def test_which_addresses_are_not_hosts(cidr, expected):
    assert sfp_nmap._network_and_broadcast(cidr) == expected


def test_a_single_address_scan_is_unchanged():
    assert "--exclude" not in _cmd("10.20.30.5", netblock=False)
