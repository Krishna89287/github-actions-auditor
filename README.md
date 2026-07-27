# github-actions-auditor

> Your CI has your secrets and a write token. Check who else can reach it.

A workflow is code with credentials attached, and it runs on input from strangers.
That combination is how build systems get taken, and the mistakes that allow it look
completely ordinary in review: a checkout of the wrong ref, a pull request title
echoed into a shell, an action pinned to a tag someone else can move.

This reads a workflow file and points at those, with the reason rather than a rule id.

## What it looks like running

```
$ make demo

verdict: fail   critical: 1  high: 2  medium: 3

  [critical] pull_request_target_checkout build.steps[0]
             pull_request_target checks out the pull request's own code. That code runs
             with your secrets and a write token, so any fork can take them. Use
             pull_request, or do not check out the head ref.

  [high    ] script_injection             build.steps[3]
             github.event.pull_request.title is interpolated straight into run. Someone
             titles a pull request with a shell command and it executes on your runner.
             Put it in an env: var and use "$VAR" instead.

  [high    ] secret_echoed                build.steps[4]
             secrets.NPM_TOKEN appears in a step that echoes. Actions masks known secrets
             in logs, but not once they are transformed, base64'd, or sent somewhere.

  [medium  ] default_permissions          workflow
             No permissions block, so the token gets whatever the repository default is,
             which on older repositories is write access to everything. Set the top level
             to permissions: contents: read and grant more per job.
```

That workflow is fourteen lines and every one of them is something people really
write. The first finding is the whole game: `pull_request_target` exists so that a
fork's pull request can be labelled or commented on, which means it runs with the
base repository's secrets on purpose. Checking out the fork's own code under it
hands a stranger both.

## How it flows

```mermaid
flowchart TD
    A[Workflow YAML] --> B[Parse]
    B --> C{Trigger is pull_request_target?}
    C -->|yes| D{Checks out the PR head ref?}
    D -->|yes| E[critical: fork code runs with your secrets]
    B --> F{Any permissions block?}
    F -->|no| G[medium: token gets the repo default]
    B --> H[Each step]
    H --> I{Untrusted input inside run?}
    I -->|yes| J[high: script injection]
    H --> K{Secret echoed?}
    K -->|yes| L[high: secret may reach the log]
    H --> M{uses pinned to a SHA?}
    M -->|no| N[medium: tags move]
    E --> O[Findings, worst first]
    G --> O
    J --> O
    L --> O
    N --> O
```

## Getting started

```bash
make dev       # pytest and PyYAML
make demo      # audit the workflow above
make test      # full test suite
```

```python
from github_actions_auditor.auditor import audit_workflow

result = audit_workflow(open(".github/workflows/ci.yml").read())
if result["verdict"] == "fail":
    for finding in result["findings"]:
        print(finding["level"], finding["rule"], finding["where"])
```

## The one that catches people

A bare `on:` in YAML 1.1 parses as the boolean `true`, not the string `"on"`. So
`workflow["on"]` is missing and `workflow[True]` holds the triggers. Nearly every
workflow ever written uses the bare form, so a tool that reads `workflow["on"]` and
finds nothing quietly audits none of them and reports a pass. There is a test for it.

## What it is not

A linter, not a proof. It reads one file at a time and knows nothing about what your
actions actually do, so a malicious action pinned to a perfectly good SHA passes here.
The rules are the mistakes I have seen reach production, not the full set. For the
supply chain side, pin by SHA and use Dependabot to move the pins for you.

**Stack:** Python · PyYAML · GitHub Actions · CI security

---

Built by [Krishna Gove](https://github.com/Krishna89287), working on AI and cloud infrastructure in Munich.
