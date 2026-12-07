#!/usr/bin/env python3
"""Mechanical checks for ASD-STE100 Simplified Technical English (Issue 9).

Usage: python3 spec/ste-check.py [-w] [-q] [page ...]

With no page, the script reads all the spec pages. It exits with status 1 when it finds an error.
  -w  also print warnings (possible passive voice, "-ing" words, words to examine)
  -q  print only the totals for each page

This script is not a certified STE checker. It does not contain the STE dictionary.
It finds the errors that a program can find: long sentences, long paragraphs, semicolons,
contractions, tenses that are not permitted, British spelling, and a short list of words
that STE does not approve. A person must read the text for the other rules.
"""
import html.parser
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent
MAX_WORDS = 25       # rule 6.3, descriptive text. Procedures: 20 (rule 5.1), not checked here.
MAX_SENTENCES = 6    # maximum sentences in one paragraph

SKIP = {"code", "pre", "script", "style", "kbd", "noscript", "title"}
BLOCK = {"p", "li", "td", "th", "h1", "h2", "h3", "h4", "dt", "dd", "div", "ul", "ol", "table",
         "tr", "article", "header", "section", "figcaption", "summary", "br", "aside", "main"}
SKIP_CLASS = {"chip", "id", "foot", "eyebrow", "crate", "num"}

# Words that the STE dictionary does not approve, with a word that it approves.
# The list comes from memory of the dictionary. Use the STE dictionary when you can.
WORDS = {
    r"should": "must (or: we recommend)", r"shall": "must", r"may": "can", r"might": "can / possibly",
    r"could": "can", r"would": "write the sentence again",
    r"needs?|needed": "must / necessary", r"requires?|required": "must / necessary",
    r"ensures?|ensured": "make sure", r"utili[sz]e[sd]?": "use", r"performs?|performed": "do",
    r"obtains?|obtained": "get", r"provides?|provided": "give / supply",
    r"allows?|allowed": "let / permit", r"whether": "if", r"however": "but",
    r"therefore": "thus / as a result", r"whilst": "while", r"upon": "on", r"via": "through / with",
    r"prior": "before", r"commences?|commenced": "start", r"begins?|began|begun": "start",
    r"terminates?|terminated": "stop", r"attempts?|attempted": "try (v) / use TN 'attempt' as a noun only",
    r"assists?|assisted": "help", r"numerous": "many", r"accomplish(es|ed)?": "do",
    r"achieves?|achieved": "get", r"indicates?|indicated": "show", r"demonstrates?|demonstrated": "show",
    r"chooses?|chose|chosen": "select", r"picks?|picked": "select", r"avoids?|avoided": "prevent",
    r"currently": "at this time / now", r"big": "large", r"within": "in", r"whereas": "but",
    r"regarding|concerning": "about", r"wants?|wanted": "write the sentence again",
    r"otherwise": "if not", r"hence": "thus", r"moreover|furthermore": "also",
    r"nevertheless|nonetheless": "but", r"despite": "write the sentence again",
    r"amongst": "among", r"towards": "to", r"afterwards": "then",
}
PHRASES = {
    r"in order to": "to", r"due to": "because of", r"as well as": "and", r"a number of": "some",
    r"carr(y|ies|ied) out": "do", r"make use of": "use", r"in case": "if", r"so as to": "to",
    r"rather than": "and not / instead of", r"as long as": "if", r"in addition": "also",
    r"with regard to|with respect to": "about", r"at this point in time": "at this time",
    r"where possible": "if it is possible", r"take into account": "include",
}
LATIN = r"\b(e\.g\.|i\.e\.|etc\.|vs\.?|cf\.|viz\.)"
BRITISH = (r"\b\w*(isation|isations|ising|iser|isers)\b|\b\w+(ise|ises|ised)\b|"
           r"\b(behaviour\w*|licence\w*|colour\w*|favour\w*|honour\w*|centre\w*|defence\w*|grey|"
           r"programme\w*|analyse\w*|fulfil|labelled|labelling|modelled|modelling|cancelled|"
           r"cancelling|travell\w+|judgement|catalogue\w*|artefact\w*|ageing|neighbour\w*|"
           r"unauthoris\w+|authoris\w+)\b")
BRITISH_OK = {"promise", "promises", "promised", "raise", "raises", "raised", "precise", "concise",
              "exercise", "exercises", "otherwise", "wise", "likewise", "noise", "premise", "premises",
              "enterprise", "advertise", "advertises", "advertised", "supervise", "revise", "revised",
              "revises", "compromise", "compromised", "compromises", "surprise", "surprises",
              "surprised", "expertise", "arise", "arises", "rise", "rises", "disguise", "franchise",
              "comprise", "comprises", "comprised", "devise", "devised", "advise", "advised", "advises",
              "paradise", "demise", "poise", "praise", "bruise", "cruise", "merchandise", "clockwise"}
IRREGULAR = ("sent|held|kept|written|shown|given|made|built|done|set|read|run|taken|known|seen|"
             "found|lost|left|put|bound|drawn|hidden|broken|forgotten|gone|begun|brought|bought|"
             "told|sold|paid|met|led|fed|cut|shut|hit|spent|won|worn|thrown|grown|frozen|stolen")
PERFECT = re.compile(rf"\b(has|have|had|having)\s+(not\s+|never\s+|already\s+|also\s+)?"
                     rf"(been|\w+ed|{IRREGULAR})\b", re.I)
PROGRESSIVE = re.compile(r"\b(is|are|was|were|am|be|been)\s+(not\s+|still\s+|now\s+)?[a-z]+ing\b", re.I)
PASSIVE = re.compile(rf"\b(is|are|was|were|be|been|being)\s+(\w+ly\s+|not\s+|never\s+|always\s+|"
                     rf"only\s+|also\s+)*(\w+ed|{IRREGULAR})\b", re.I)
CONTRACTION = re.compile(r"\b\w+n['’]t\b|\b\w+['’](re|ve|ll|d|m)\b|"
                         r"\b(it|that|there|what|who|here|let|he|she|where)['’]s\b", re.I)
ING = re.compile(r"\b[a-z]{2,}ing\b", re.I)
ING_OK = {"thing", "nothing", "something", "anything", "everything", "string", "during", "ring",
          "bring", "sibling", "spring", "king", "wing", "ping", "warning", "meaning", "heading",
          "missing", "pending", "signing", "phishing", "padding", "encoding", "binding", "mapping",
          "logging", "tracing", "linking", "sealing", "routing", "timing", "hashing", "onboarding",
          "provisioning", "versioning", "nesting", "testing", "fuzzing", "polling", "caching",
          "rendering", "styling", "billing", "naming", "wording", "spelling", "writing", "setting",
          "listing", "ordering", "pairing", "pricing", "sizing", "branding", "tooling", "training",
          "handling", "pinning", "throttling", "limiting", "sharding", "indexing", "parsing",
          "streaming", "scheduling", "monitoring", "reporting", "licensing", "sibling"}
EXAMINE = re.compile(r"\b(since|once|as|while|which|being|there is|there are)\b", re.I)


class Blocks(html.parser.HTMLParser):
    """Collect the visible text of a page as a list of blocks. Code becomes the word CODE."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.buf, self.skip, self.stack = [], [], 0, []
        self.in_index = False

    def flush(self):
        text = re.sub(r"\s+", " ", "".join(self.buf)).strip()
        if text:
            self.blocks.append((self.getpos()[0], text))
        self.buf = []

    def handle_comment(self, data):
        if "index:start" in data:
            self.flush()
            self.in_index = True
        elif "index:end" in data:
            self.buf = []
            self.in_index = False

    def handle_starttag(self, tag, attrs):
        classes = set((dict(attrs).get("class") or "").split())
        hidden = tag in SKIP or bool(classes & SKIP_CLASS)
        if tag in BLOCK:
            self.flush()
        if tag not in ("br", "img", "meta", "link", "input", "hr", "col", "wbr"):
            self.stack.append((tag, hidden))
            if hidden:
                if not self.skip and tag in ("code", "kbd"):
                    self.buf.append(" CODE ")
                self.skip += 1

    def handle_endtag(self, tag):
        while self.stack:
            top, hidden = self.stack.pop()
            if hidden:
                self.skip -= 1
            if top == tag:
                break
        if tag in BLOCK:
            self.flush()

    def handle_data(self, data):
        if not self.skip and not self.in_index:
            self.buf.append(data)


def sentences(block):
    """Divide a block into sentences. Text in parentheses is one word (rule 8.5) and its own sentence."""
    inner = re.findall(r"\(([^()]*)\)", block)
    outer = re.sub(r"\([^()]*\)", " PAREN ", block)
    parts = re.split(r"(?<=[.?!])[\"'”’)]*\s+(?=[A-Z\"'“‘(]|CODE\b)|:\s+(?=[A-Z])|:\s*$", outer)
    return [p.strip() for p in parts if p and p.strip()], [i.strip() for i in inner if i.strip()]


def words(sentence):
    return [w for w in sentence.split() if re.search(r"[A-Za-z0-9]", w)]


def check(path):
    parser = Blocks()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.flush()
    errors, warnings = [], []
    for line, block in parser.blocks:
        prose = block.replace("CODE", " ")
        outer, inner = sentences(block)
        real = [s for s in outer if len(words(s)) > 2]
        if len(real) > MAX_SENTENCES:
            errors.append((line, "paragraph", f"{len(real)} sentences (maximum {MAX_SENTENCES}): {block[:70]}…"))
        for s in outer + inner:
            n = len(words(s))
            if n > MAX_WORDS:
                errors.append((line, "length", f"{n} words: {s[:110]}…"))
        if ";" in prose:
            errors.append((line, "semicolon", block[max(0, block.find(';') - 60):block.find(';') + 30]))
        for m in CONTRACTION.finditer(prose):
            errors.append((line, "contraction", m.group(0)))
        for m in re.finditer(LATIN, prose, re.I):
            errors.append((line, "latin", m.group(0)))
        for m in PERFECT.finditer(prose):
            errors.append((line, "tense", f"'{m.group(0)}' (use simple present, simple past or future)"))
        for m in PROGRESSIVE.finditer(prose):
            if m.group(0).split()[-1].lower() not in ING_OK:
                errors.append((line, "tense", f"'{m.group(0)}' (no progressive tense)"))
        for m in re.finditer(BRITISH, prose, re.I):
            if m.group(0).lower() not in BRITISH_OK:
                errors.append((line, "spelling", f"'{m.group(0)}' (use American English)"))
        for pattern, use in WORDS.items():
            for m in re.finditer(rf"\b({pattern})\b", prose, re.I):
                if m.group(0) == "May":
                    continue
                errors.append((line, "word", f"'{m.group(0)}' -> {use}"))
        for pattern, use in PHRASES.items():
            for m in re.finditer(rf"\b({pattern})\b", prose, re.I):
                errors.append((line, "word", f"'{m.group(0)}' -> {use}"))
        for m in PASSIVE.finditer(prose):
            warnings.append((line, "passive?", m.group(0)))
        for m in ING.finditer(prose):
            if m.group(0).lower() not in ING_OK:
                warnings.append((line, "-ing", m.group(0)))
        for m in EXAMINE.finditer(prose):
            warnings.append((line, "examine", f"'{m.group(0)}' (one meaning only: since/once = time, as = comparison)"))
    return errors, warnings


def main(argv):
    flags = {a for a in argv if a.startswith("-")}
    names = [a for a in argv if not a.startswith("-")]
    paths = [pathlib.Path(n) for n in names] or sorted(ROOT.glob("*.html")) + sorted(ROOT.glob("features/*.html"))
    total_e = total_w = 0
    for path in paths:
        errors, warnings = check(path)
        total_e += len(errors)
        total_w += len(warnings)
        try:
            shown = path.resolve().relative_to(ROOT)
        except ValueError:
            shown = path
        if "-q" not in flags:
            for line, kind, detail in errors:
                print(f"{shown}:{line}: error {kind}: {detail}")
            if "-w" in flags:
                for line, kind, detail in warnings:
                    print(f"{shown}:{line}: warning {kind}: {detail}")
        print(f"{shown}: {len(errors)} errors, {len(warnings)} warnings")
    print(f"total: {total_e} errors, {total_w} warnings in {len(paths)} pages")
    return 1 if total_e else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
