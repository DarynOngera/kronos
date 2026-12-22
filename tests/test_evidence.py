import tempfile
import unittest
from pathlib import Path

from core.evidence import parse_nmap
from workflows.analyze import _evidence_host_groups, _evidence_queries


class EvidenceTests(unittest.TestCase):
    def test_analysis_queries_distinct_open_services_and_groups_hosts(self):
        data = {"format": "nmap_xml", "observations": [
            {"host": "192.0.2.1", "hostnames": ["web.example.test"], "state": "open",
             "service": "https", "product": "Example Server", "version": "2.4"},
            {"host": "192.0.2.1", "hostnames": ["web.example.test"], "state": "open",
             "service": "https", "product": "Example Server", "version": "2.4"},
            {"host": "192.0.2.2", "hostnames": [], "state": "open", "service": "ssh"},
        ]}
        self.assertEqual(_evidence_queries(data), ["Example Server 2.4", "ssh"])
        groups = _evidence_host_groups(data)
        self.assertEqual(len(groups), 2)
        self.assertIn("web.example.test", groups[0])

    def test_nmap_parse_extracts_ip_hostname_product_and_version(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.xml"
            path.write_text('<nmaprun><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>'
                            '<hostnames><hostname name="web.example.test" type="PTR"/></hostnames>'
                            '<ports><port protocol="tcp" portid="443"><state state="open"/>'
                            '<service name="https" product="Example Server" version="2.4"/>'
                            '</port></ports></host></nmaprun>')
            result = parse_nmap(path)
        self.assertEqual(result[0]["host"], "192.0.2.1")
        self.assertEqual(result[0]["hostnames"], ["web.example.test"])
        self.assertEqual(result[0]["product"], "Example Server")

    def test_nmap_host_without_ports_is_preserved_for_scope_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.xml"
            path.write_text('<nmaprun><host><address addr="192.0.2.9" addrtype="ipv4"/>'
                            '<hostnames><hostname name="outside.example.test"/></hostnames>'
                            '<ports/></host></nmaprun>')
            result = parse_nmap(path)
        self.assertEqual(result[0]["host"], "192.0.2.9")
        self.assertEqual(result[0]["hostnames"], ["outside.example.test"])

    def test_nmap_parse_rejects_malformed_xml_and_wrong_root(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.xml"
            path.write_text("<nmaprun>")
            with self.assertRaisesRegex(ValueError, "Invalid Nmap XML"):
                parse_nmap(path)
            path.write_text("<scan/>")
            with self.assertRaisesRegex(ValueError, "root element must be nmaprun"):
                parse_nmap(path)


if __name__ == "__main__":
    unittest.main()
