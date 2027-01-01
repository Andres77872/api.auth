import pytest

from src.Util.client_network import client_network


@pytest.mark.parametrize(("address", "network"), [
    ("198.51.100.7", "198.51.100.7"),
    ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
    ("2001:0DB8:0001:0002:ffff::9", "2001:db8:1:2::/64"),
    ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
    ("::ffff:198.51.100.7", "198.51.100.7"),
    ("unknown", "unknown"),
])
def test_ipv6_counts_by_subscriber_network(address, network):
    assert client_network(address) == network
