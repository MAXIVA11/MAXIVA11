"""Update cve-credits.svg with the current numbers from CVE Census (Webcracy.ch).

Only numbers are taken from the feed. If the feed is missing or looks wrong,
the script exits with an error and leaves the card as it is.
"""
import json
import re
import sys
import urllib.request

FEED = "https://cve.webcracy.ch/data/researcher/max-ivankovsky.json"
CARD = "cve-credits.svg"
BAR_WIDTH = 136


def load(source):
    if not source.startswith("https://"):
        with open(source, encoding="utf-8") as f:
            return json.load(f)
    request = urllib.request.Request(source, headers={"User-Agent": "cve-credits-card"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def read_numbers(feed):
    stats = feed["stats"]
    severities = {row["s"]: int(row["n"]) for row in feed["severities"]}
    total = int(stats["n"])
    critical = severities.get("CRITICAL", 0)
    high = severities.get("HIGH", 0)
    medium = severities.get("MEDIUM", 0)
    mean = float(stats["mean_cvss"])
    if total < 1 or min(critical, high, medium) < 0 or critical + high + medium > total:
        raise ValueError("severity counts do not add up")
    if not 0 <= mean <= 10:
        raise ValueError("mean CVSS is out of range")
    return total, critical, high, medium, mean


def set_box(svg, x, label, value, share):
    """Rewrite the label, value and bar of the box whose text starts at x."""
    width = max(7, round(BAR_WIDTH * share)) if share else 0
    edits = [
        (rf'(<text x="{x}" y="126"[^>]*>)[^<]*', label),
        (rf'(<text x="{x}" y="166"[^>]*>)[^<]*', value),
        (rf'(<rect class="aura-bar" x="{x}" y="186" width=")\d+', str(width)),
    ]
    for pattern, text in edits:
        svg, count = re.subn(pattern, lambda m: m.group(1) + text, svg)
        if count != 1:
            raise ValueError(f"box at x={x} not found in {CARD}")
    return svg


def main():
    total, critical, high, medium, mean = read_numbers(load(sys.argv[1] if len(sys.argv) > 1 else FEED))
    top_label = "Critical + High" if critical else "High"
    top = critical + high
    with open(CARD, encoding="utf-8", newline="") as f:
        svg = f.read()
    svg = set_box(svg, 56, "CVEs", str(total), 1)
    svg = set_box(svg, 260, top_label, str(top), top / total)
    svg = set_box(svg, 464, "Medium", str(medium), medium / total)
    svg = set_box(svg, 668, "Mean CVSS", f"{mean:.1f}", mean / 10)
    summary = f"{total} CVE credits, {top} {top_label.lower()}, {medium} medium, mean CVSS {mean:.1f}"
    svg, count = re.subn(r'aria-label="[^"]*"', f'aria-label="Max Ivankovsky on CVE Census: {summary}"', svg)
    if count != 1:
        raise ValueError("aria-label not found")
    with open(CARD, "w", encoding="utf-8", newline="") as f:
        f.write(svg)
    print(summary)


if __name__ == "__main__":
    main()
