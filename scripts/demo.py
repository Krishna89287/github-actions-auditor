"""Audit a workflow that looks completely normal and is not."""
from __future__ import annotations

from github_actions_auditor.auditor import audit_workflow

# Every line of this is something people really write.
WORKFLOW = """
name: PR checks
on: [pull_request_target]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@v4
      - run: npm ci && npm test
      - run: echo "Thanks for '${{ github.event.pull_request.title }}'"
      - run: echo "${{ secrets.NPM_TOKEN }}" > .npmrc
"""


def main() -> None:
    result = audit_workflow(WORKFLOW)

    print(f"\nverdict: {result['verdict']}   ", end="")
    print("  ".join(f"{level}: {n}" for level, n in result["counts"].items()))
    print()

    for finding in result["findings"]:
        print(f"  [{finding['level']:<8}] {finding['rule']:<28} {finding['where']}")
        for line in _wrap(finding["detail"], 76):
            print(f"             {line}")
        print()


def _wrap(text: str, width: int) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        if len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


if __name__ == "__main__":
    main()
