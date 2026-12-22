import unittest
from unittest.mock import patch

from core.scope_guard import target_authorized


class ScopeGuardTests(unittest.TestCase):
    def test_excluded_ipv4_and_ipv6_cidrs_override_allowed_networks(self):
        config = {"authorization": "AUTHORIZED", "targets": [],
                  "excluded_targets": ["192.0.2.64/26", "2001:db8:1::/48"],
                  "allowed_networks": ["192.0.2.0/24", "2001:db8::/32"],
                  "allowed_domains": []}
        with patch("core.scope_guard.CONFIG", config):
            self.assertFalse(target_authorized("192.0.2.70"))
            self.assertTrue(target_authorized("192.0.2.10"))
            self.assertFalse(target_authorized("2001:db8:1::7"))
            self.assertTrue(target_authorized("2001:db8:2::7"))

    def test_exact_hostname_exclusion_is_case_insensitive(self):
        config = {"authorization": "AUTHORIZED", "targets": [],
                  "excluded_targets": ["blocked.example.test"],
                  "allowed_domains": ["example.test"], "allowed_networks": []}
        with patch("core.scope_guard.CONFIG", config):
            self.assertFalse(target_authorized("BLOCKED.EXAMPLE.TEST."))

    def test_malformed_network_configuration_fails_closed(self):
        config = {"authorization": "AUTHORIZED", "targets": ["host.example.test"],
                  "excluded_targets": ["192.0.2.0/not-a-mask"],
                  "allowed_domains": [], "allowed_networks": []}
        with patch("core.scope_guard.CONFIG", config):
            self.assertFalse(target_authorized("host.example.test"))


if __name__ == "__main__":
    unittest.main()
