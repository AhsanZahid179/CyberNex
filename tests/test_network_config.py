import unittest

from network import network_config as net


class TopologyTests(unittest.TestCase):
    def test_default_topology_is_valid(self):
        self.assertEqual(net.validate_topology(), [])

    def test_expected_lab_shape(self):
        self.assertEqual(len(net.SWITCHES), 2)
        roles = [h.role for h in net.HOSTS]
        self.assertEqual(roles.count(net.HostRole.SERVER), 1)
        self.assertEqual(roles.count(net.HostRole.TESTER), 1)
        self.assertEqual(roles.count(net.HostRole.CLIENT) + roles.count(net.HostRole.ADMIN), 4)

    def test_lookup_and_protection(self):
        self.assertEqual(net.host_by_ip("10.0.0.10").host_id, "web_server")
        self.assertTrue(net.is_protected_ip("10.0.0.1"))
        self.assertTrue(net.is_protected_ip("10.0.0.10"))
        self.assertFalse(net.is_protected_ip("10.0.0.66"))
        self.assertIsNone(net.host_by_ip("not-an-ip"))
        self.assertFalse(net.is_lab_ip("8.8.8.8"))
        self.assertTrue(net.is_lab_ip("10.0.0.200"))

    def test_detects_bad_definitions(self):
        bad_hosts = net.HOSTS + (
            net.HostSpec("dup", "h9", "10.0.0.10", "00:00:00:00:00:99", "s1", net.HostRole.CLIENT, False),
            net.HostSpec("outside", "h8", "192.168.1.5", "zz", "s9", net.HostRole.SERVER, False),
        )
        errors = " | ".join(net.validate_topology(hosts=bad_hosts))
        self.assertIn("duplicate IP", errors)
        self.assertIn("outside lab subnet", errors)
        self.assertIn("invalid MAC", errors)
        self.assertIn("unknown switch", errors)
        self.assertIn("must be protected", errors)


if __name__ == "__main__":
    unittest.main()
