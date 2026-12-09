#!/usr/bin/env python3
"""Regenerate the decision index in decisions.html from the decision records in the spec pages.

Usage: python3 spec/build-index.py
Also checks that decision ids are unique and that every internal link resolves.
"""
import html
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent
PAGES = [
    "01-principles.html", "02-workspace.html", "03-dependencies.html", "04-cryptography.html",
    "05-architecture.html", "06-http-api.html", "07-storage.html", "08-adapters.html",
    "09-assurance.html", "10-roadmap.html",
    "features/sessions.html", "features/credentials.html", "features/oauth-client.html",
    "features/passwordless.html", "features/two-factor.html", "features/passkeys.html",
    "features/tokens.html", "features/organizations.html", "features/oauth-provider.html",
    "features/enterprise.html", "features/platform.html",
]
RECORD = re.compile(
    r'<article class="decision[^"]*" id="([^"]+)">\s*<header><span class="id">([^<]+)</span>'
    r'<span class="chip (\w+)">([^<]+)</span><h3>(.*?)</h3></header>(.*?)</article>',
    re.S,
)
ASK = re.compile(r'<p class="ask">(.*?)</p>', re.S)
TITLE = re.compile(r"<title>(.*?) · pqauth spec</title>")
TAG = re.compile(r"<[^>]+>")


def text(fragment):
    return re.sub(r"\s+", " ", html.unescape(TAG.sub("", fragment))).strip()


def question(fragment):
    """The text of an ask paragraph without its leading label."""
    body = re.sub(r"^\s*<b>[^<]*</b>", "", fragment)
    return text(body) or "Several questions; see the record."


def collect():
    records, problems, seen = [], [], {}
    for page in PAGES:
        source = (ROOT / page).read_text(encoding="utf-8")
        title = TITLE.search(source)
        page_title = title.group(1) if title else page
        declared = len(re.findall(r'<article class="decision', source))
        found = RECORD.findall(source)
        if declared != len(found):
            problems.append(f"{page}: {declared} decision articles but {len(found)} parsed")
        for anchor, shown, status, label, heading, body in found:
            if anchor != shown:
                problems.append(f"{page}: id {anchor} is displayed as {shown}")
            if anchor in seen:
                problems.append(f"{page}: duplicate id {anchor} (also in {seen[anchor]})")
            seen[anchor] = page
            ask = ASK.search(body)
            records.append({
                "id": anchor, "status": status, "label": label, "title": heading.strip(),
                "page": page, "page_title": page_title,
                "ask": question(ask.group(1)) if ask else "",
            })
    return records, problems, seen


def check_links(ids):
    problems = []
    files = [p for p in ROOT.rglob("*.html")]
    for path in files:
        source = path.read_text(encoding="utf-8")
        local_ids = set(re.findall(r'\bid="([^"]+)"', source))
        for href in re.findall(r'href="([^"]+)"', source):
            if href.startswith(("http://", "https://", "mailto:")):
                continue
            target, _, fragment = href.partition("#")
            target_path = (path.parent / target).resolve() if target else path
            if not target_path.exists():
                problems.append(f"{path.relative_to(ROOT)}: missing file {href}")
                continue
            if fragment:
                if target:
                    known = set(re.findall(r'\bid="([^"]+)"', target_path.read_text(encoding="utf-8")))
                else:
                    known = local_ids
                if fragment not in known:
                    problems.append(f"{path.relative_to(ROOT)}: missing anchor {href}")
    return problems


def table(rows, with_question=False):
    head = "<th>Id</th><th>Decision</th><th>Page</th>" + ("<th>Question</th>" if with_question else "")
    out = ['<div class="scroll"><table>', f"<thead><tr>{head}</tr></thead>", "<tbody>"]
    for r in rows:
        link = f'{r["page"]}#{r["id"]}'
        cells = (
            f'<td><a href="{link}"><code>{r["id"]}</code></a></td>'
            f'<td>{r["title"]}</td><td>{html.escape(r["page_title"])}</td>'
        )
        if with_question:
            cells += f'<td>{html.escape(r["ask"])}</td>'
        out.append(f"<tr>{cells}</tr>")
    out += ["</tbody></table></div>"]
    return "\n".join(out)


def main():
    records, problems, ids = collect()
    groups = [
        ("open", "Open questions", "Needs your answer. Recommendations are on the linked records.", True),
        ("agreed", "Agreed", "Settled by your brief or your answers.", False),
        ("proposed", "Proposed", "Recommended and written into the design, awaiting your confirmation.", False),
        ("later", "Scheduled after milestone 1", "", False),
        ("out", "Out of scope", "", False),
    ]
    counts = {key: sum(1 for r in records if r["status"] == key) for key, *_ in groups}
    summary = ", ".join(f"{counts[key]} {name.lower()}" for key, name, *_ in groups if counts[key])
    parts = [f"<p><strong>{len(records)} decision records:</strong> {summary}.</p>"]
    for key, name, blurb, with_question in groups:
        rows = [r for r in records if r["status"] == key]
        if not rows:
            continue
        parts.append(f"<h2>{name} ({len(rows)})</h2>")
        if blurb:
            parts.append(f"<p>{blurb}</p>")
        parts.append(table(rows, with_question))
    target = ROOT / "decisions.html"
    source = target.read_text(encoding="utf-8")
    start, end = "<!-- index:start -->", "<!-- index:end -->"
    if start not in source or end not in source:
        sys.exit("decisions.html is missing the index markers")
    before, rest = source.split(start, 1)
    _, after = rest.split(end, 1)
    target.write_text(before + start + "\n" + "\n".join(parts) + "\n" + end + after, encoding="utf-8")

    problems += check_links(ids)
    print(f"{len(records)} records: {summary}")
    for problem in problems:
        print("PROBLEM", problem)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
