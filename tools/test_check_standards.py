import io
import unittest
from unittest.mock import patch
from urllib.request import Request

import check_standards as standards


class StandardsBoundsTest(unittest.TestCase):
    def test_redirects_stay_on_origin(self):
        handler = standards.SameOriginRedirect()
        request = Request(standards.DOC_API)
        target = standards.DOC_API + "document/"
        self.assertEqual(handler.redirect_request(request, None, 302, "", {}, target).full_url, target)
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "", {}, standards.RFC_EDITOR)

    def test_fetch_reads_only_its_response_budget(self):
        with (patch.object(standards, "MAX_RESPONSE_BYTES", 2),
              patch.object(standards, "build_opener") as opener):
            opener.return_value.open.return_value = io.BytesIO(b"[1]")
            with self.assertRaisesRegex(ValueError, "size limit"):
                standards.fetch(standards.RFC_EDITOR)

    def test_pagination_stops_at_limit_and_checks_next_origin(self):
        page = {"objects": [1], "meta": {"next": "?offset=1"}}
        with patch.object(standards, "MAX_PAGES", 1), patch.object(standards, "fetch", return_value=page) as fetch:
            results = standards.records("document/")
            self.assertEqual(next(results), 1)
            with self.assertRaisesRegex(ValueError, "page budget"):
                next(results)
            fetch.assert_called_once()
        page["meta"]["next"] = standards.RFC_EDITOR
        with patch.object(standards, "fetch", return_value=page) as fetch:
            with self.assertRaisesRegex(ValueError, "pagination origin"):
                list(standards.records("document/"))
            fetch.assert_called_once()
