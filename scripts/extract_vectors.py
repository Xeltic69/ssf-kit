"""Extract JSON examples from the OpenID SSF/CAEP/RISC final spec HTML and RFC text files.

Usage: python scripts/extract_vectors.py <spec-dir> <out-dir>

Each example becomes one JSON file. Files are named after the spec, figure number and
a classification of the payload. The raw spec documents are not stored in this repo.
"""

import html
import json
import re
import sys
from pathlib import Path

SPECS = {
    "ssf": "openid-sharedsignals-framework-1_0-final.html",
    "caep": "openid-caep-1_0-final.html",
    "risc": "openid-risc-1_0-final.html",
}


def classify(v):
    if isinstance(v, list):
        return "stream-config-list"
    if "events" in v:
        return "set"
    if "issuer" in v and ("jwks_uri" in v or "delivery_methods_supported" in v):
        return "transmitter-config"
    if "subject" in v and "stream_id" in v:
        return "add-subject" if "verified" in v else "subject-request"
    if "stream_id" in v and "status" in v:
        return "stream-status"
    if "stream_id" in v and "state" in v:
        return "verification-request"
    if "stream_id" in v or "delivery" in v:
        return "stream-config"
    if "format" in v:
        return "subject"
    if "sets" in v or "ack" in v or "returnImmediately" in v or "maxEvents" in v:
        return "poll"
    return "fragment"


def strip_http(text):
    lines = text.strip().splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith(("{", "[")):
            return "\n".join(lines[i:])
    return ""


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    count = 0
    for spec, fname in SPECS.items():
        doc = (src / fname).read_text(encoding="utf-8")
        for m in re.finditer(r"<pre>(.*?)</pre>", doc, re.S):
            body = strip_http(html.unescape(re.sub(r"<[^>]+>", "", m.group(1))))
            if not body:
                continue
            try:
                value = json.loads(body)
            except json.JSONDecodeError:
                continue
            fig = re.findall(r'<figure id="figure-(\d+)">', doc[: m.start()])
            sec = re.findall(r'id="section-([0-9.]+)-', doc[: m.start()])
            # A <pre> belongs to the last opened figure only if no </figure> follows it.
            tail = doc[: m.start()]
            in_fig = fig and tail.rfind("<figure") > tail.rfind("</figure>")
            tag = f"fig{int(fig[-1]):02d}" if in_fig else f"sec{sec[-1] if sec else 'x'}"
            kind = classify(value)
            name = f"{spec}-{tag}-{kind}.json"
            n = 2
            while (out / name).exists():
                name = f"{spec}-{tag}-{kind}-{n}.json"
                n += 1
            (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            count += 1
    print(f"wrote {count} vectors")


if __name__ == "__main__":
    main()


def extract_rfc_text(path, prefix, out):
    """Extract brace-balanced JSON examples from an RFC plain-text file."""
    text = path.read_text(encoding="utf-8")
    # Drop page headers/footers and form feeds.
    text = re.sub(r"\n\S.*\[Page \d+\]\n\f\n.*\n", "\n", text)
    count = 0
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == "{":
            depth, buf, j = 0, [], i
            while j < len(lines):
                buf.append(lines[j])
                depth += lines[j].count("{") - lines[j].count("}")
                j += 1
                if depth == 0:
                    break
            try:
                value = json.loads("\n".join(buf))
            except json.JSONDecodeError:
                i += 1
                continue
            fig = next((m.group(1) for k in range(j, min(j + 4, len(lines)))
                        if (m := re.search(r"Figure (\d+):", lines[k]))), "x")
            name = f"{prefix}-fig{int(fig):02d}-{classify(value)}.json"
            (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            count += 1
            i = j
        else:
            i += 1
    return count


if __name__ == "__main__" and len(sys.argv) > 3:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    print("rfc9493:", extract_rfc_text(src / "rfc9493.txt", "rfc9493", out))
    print("rfc8936:", extract_rfc_text(src / "rfc8936.txt", "rfc8936", out))
