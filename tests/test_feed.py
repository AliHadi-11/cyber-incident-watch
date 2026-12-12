import json
import unittest
from unittest.mock import patch

from scripts import update_feed as feed


class FeedTests(unittest.TestCase):
    def test_rss_keeps_only_title_date_and_official_link(self):
        raw = b"""<rss><channel>
          <item><title>Official advisory</title><link>https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-001/?tracking=ignore</link>
            <pubDate>Wed, 04 Mar 2026 12:00:00 GMT</pubDate><description>Never include this</description></item>
          <item><title>Untrusted</title><link>https://www.cert.cyber.gouv.fr.example/avis/foo</link></item>
          <item><title>Outside alert paths</title><link>https://www.cert.cyber.gouv.fr/leaks/foo</link></item></channel></rss>"""
        self.assertEqual(feed.parse_rss(raw, "CERT-FR"), [{
            "type": "advisory", "title": "Official advisory",
            "url": "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-001/",
            "publishedDate": "2026-03-04", "source": "CERT-FR"}])

    def test_rss_rejects_dtd(self):
        with self.assertRaises(ValueError):
            feed.parse_rss(b"<!DOCTYPE rss [<!ENTITY test 'x'>]><rss/>", "CERT-FR")

    def test_catalog_filters_flags_and_sensitive_keys(self):
        safe = {"Name": "ExampleOrg", "Title": "Example Org", "BreachDate": "2026-03-01",
                "AddedDate": "2026-04-01T12:20:05Z", "IsVerified": True,
                **dict.fromkeys(feed.RISK_FLAGS, False), "Description": "<not copied>",
                "Domain": "example.invalid", "PwnCount": 100, "DataClasses": ["Passwords", "Excluded category"]}
        raw = json.dumps([safe, {**safe, "IsSensitive": True},
                          {**safe, "IsVerified": False}, {**safe, "IsFraud": True}, {**safe, "Name": "bad/path"},
                          {**safe, "BreachDate": "2026-02-30"}]).encode()
        self.assertEqual(feed.parse_catalog(raw, "HIBP"), [{
            "type": "catalog", "title": "Example Org", "incidentDate": "2026-03-01",
            "indexedDate": "2026-04-01", "source": "HIBP",
            "url": "https://haveibeenpwned.com/breach/ExampleOrg",
            "impact": "Cataloged data categories: Passwords."}])

    def test_total_outage_rejects_new_snapshot(self):
        with patch.object(feed, "download", side_effect=OSError("offline")), self.assertRaises(SystemExit):
            feed.build()


if __name__ == "__main__":
    unittest.main()
