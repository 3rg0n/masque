"""Compare the reviewed MASQUE document snapshot with the upstream sources."""

import argparse
import difflib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DATATRACKER = "https://datatracker.ietf.org"
DOC_API = DATATRACKER + "/api/v1/doc/"
RFC_EDITOR = "https://www.rfc-editor.org/errata.json"
GO_RELEASE = "https://proxy.golang.org/github.com/quic-go/masque-go/@latest"
TRACKED_RFCS = ("9220", "9221", "9297", "9298", "9484", "9931")
SNAPSHOT = Path(__file__).resolve().parents[1] / "standards.json"
ORIGINS = {urlsplit(url).hostname for url in (DATATRACKER, RFC_EDITOR, GO_RELEASE)}
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_PAGES = 32


def checked_origin(url):
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in ORIGINS
            or parts.port not in (None, 443) or parts.username is not None
            or parts.password is not None or parts.fragment):
        raise ValueError("unexpected standards endpoint origin")
    return parts.hostname


class SameOriginRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if checked_origin(req.full_url) != checked_origin(newurl):
            raise ValueError("cross-origin standards redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    checked_origin(url)
    request = Request(url, headers={"User-Agent": "masque-standards-check"})
    with build_opener(SameOriginRedirect()).open(request, timeout=30) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("standards response exceeds size limit")
        return json.loads(body)


def records(resource):
    url = DOC_API + resource
    visited = set()
    while url:
        if len(visited) >= MAX_PAGES or url in visited:
            raise ValueError("standards pagination exceeded its page budget or repeated a URL")
        if checked_origin(url) != checked_origin(DATATRACKER):
            raise ValueError("unexpected standards pagination origin")
        visited.add(url)
        page = fetch(url)
        yield from page["objects"]
        next_page = page["meta"]["next"]
        url = urljoin(url, next_page) if next_page else None


def doc_summary(doc):
    return {
        "revision": doc["rev"],
        "title": doc["title"],
        "states": sorted(doc["states"]),
    }


def working_group():
    drafts = records("document/?group__acronym=masque&type__slug=draft&limit=100")
    rfcs = records("document/?group__acronym=masque&type__slug=rfc&limit=100")
    docs = {doc["name"]: doc_summary(doc) for doc in drafts
            if doc["name"].startswith("draft-ietf-masque-")}
    docs.update({doc["name"]: doc_summary(doc) for doc in rfcs})
    architecture = fetch(DOC_API + "document/draft-schinazi-masque-proxy/")
    docs[architecture["name"]] = doc_summary(architecture)
    return docs


def rfc_changes(number):
    related = records(f"relateddocument/?target__name=rfc{number}&limit=100")
    changes = []
    for relation in related:
        kind = urlsplit(relation["relationship"]).path.rstrip("/").split("/")[-1]
        source = urlsplit(relation["source"]).path.rstrip("/").split("/")[-1]
        if kind in {"updates", "obsoletes"} and source.startswith("rfc"):
            changes.append({"document": source, "relationship": kind})
    return sorted(changes, key=lambda item: (item["relationship"], item["document"]))


def verified_errata():
    documents = {"RFC" + number for number in TRACKED_RFCS}
    return sorted(
        ({"document": row["doc-id"], "id": int(row["errata_id"])}
         for row in fetch(RFC_EDITOR)
         if row["doc-id"] in documents and row["errata_status_code"] == "Verified"),
        key=lambda row: (row["document"], row["id"]),
    )


def current_snapshot():
    with ThreadPoolExecutor(max_workers=6) as executor:
        group = executor.submit(working_group)
        errata = executor.submit(verified_errata)
        go = executor.submit(fetch, GO_RELEASE)
        changes = zip(TRACKED_RFCS, executor.map(rfc_changes, TRACKED_RFCS))
        return {
            "working_group": group.result(),
            "published_rfc_changes": dict(changes),
            "verified_errata": errata.result(),
            "masque_go": go.result()["Version"],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="record a reviewed baseline")
    args = parser.parse_args()
    current = json.dumps(current_snapshot(), indent=2, sort_keys=True) + "\n"
    if args.write:
        SNAPSHOT.write_text(current, encoding="utf-8")
        return 0
    reviewed = SNAPSHOT.read_text(encoding="utf-8")
    if current == reviewed:
        print("MASQUE standards and upstream Go release match the reviewed baseline.")
        return 0
    print("Review upstream changes for wire behavior, interoperability and test impact.")
    print("".join(difflib.unified_diff(
        reviewed.splitlines(keepends=True), current.splitlines(keepends=True),
        fromfile="standards.json", tofile="upstream",
    )), end="")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
