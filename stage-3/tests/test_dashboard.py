import http.client
import re

from tests.test_http import Base

STATIC_TEST_IDS = [
    "dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
    "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk",
    "exposures-ecosystem", "exposures",
]


class DashboardPageTest(Base):
    def fetch(self, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, "/dashboard")
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r, data.decode("utf-8")

    def test_served_without_a_token(self):
        r, html = self.fetch()
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Content-Type").startswith("text/html"))
        self.assertIn("<html", html.lower())

    def test_static_test_ids_are_present(self):
        _, html = self.fetch()
        for tid in STATIC_TEST_IDS:
            self.assertIn('data-testid="%s"' % tid, html, tid)

    def test_loads_nothing_from_another_host(self):
        _, html = self.fetch()
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotRegex(html, r'(?i)\b(src|href)\s*=\s*["\']?(//|[a-z]+:)')

    def test_ecosystem_options(self):
        _, html = self.fetch()
        select = re.search(r'<select[^>]*data-testid="exposures-ecosystem"[^>]*>(.*?)</select>', html, re.S)
        self.assertIsNotNone(select)
        values = re.findall(r'<option value="([^"]*)"', select.group(1))
        self.assertEqual(values, ["", "plain", "wren", "heron", "crane"])

    def test_rows_are_built_from_data_as_text(self):
        _, html = self.fetch()
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("document.write", html)
        self.assertNotIn("eval(", html)
        # the token never goes into a URL
        self.assertNotRegex(html, r"[?&]token=")

    def test_token_is_sent_as_typed(self):
        _, html = self.fetch()
        self.assertNotIn(".trim(", html)
        self.assertIn("tokenInput.value", html)
