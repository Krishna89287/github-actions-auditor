"""Audit a GitHub Actions workflow for the ways CI gets turned into an attack."""
from __future__ import annotations

import re
from typing import Any

import yaml

# Anything a stranger can write. If one of these ends up inside a run: block, it is
# not data any more, it is the next line of the shell script.
UNTRUSTED = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.head_commit.message",
    "github.event.pull_request.head.ref",
    "github.head_ref",
)

# A tag is a moving target. Whoever owns the repo can repoint v4 whenever they like,
# and everyone using it runs the new code on their next build.
PINNED_SHA = re.compile(r"^[^@]+@[0-9a-f]{40}$")
LOCAL_ACTION = re.compile(r"^(\./|docker://)")

Finding = dict[str, str]


def _finding(level: str, rule: str, where: str, detail: str) -> Finding:
    return {"level": level, "rule": rule, "where": where, "detail": detail}


def _interpolations(text: str) -> list[str]:
    return re.findall(r"\$\{\{\s*([^}]+?)\s*\}\}", text)


def _check_script_injection(job_name: str, step_index: int, run: str) -> list[Finding]:
    findings: list[Finding] = []
    where = f"{job_name}.steps[{step_index}]"

    for expression in _interpolations(run):
        for source in UNTRUSTED:
            if source in expression:
                findings.append(
                    _finding(
                        "high",
                        "script_injection",
                        where,
                        f"{source} is interpolated straight into run. Someone titles a pull "
                        f"request with a shell command and it executes on your runner. Put it "
                        f"in an env: var and use \"$VAR\" instead.",
                    )
                )
                break
    return findings


def _check_action_pin(job_name: str, step_index: int, uses: str) -> list[Finding]:
    if LOCAL_ACTION.match(uses):
        return []
    if PINNED_SHA.match(uses):
        return []

    where = f"{job_name}.steps[{step_index}]"
    return [
        _finding(
            "medium",
            "unpinned_action",
            where,
            f"{uses} is pinned to a tag, not a commit. Tags move: whoever owns that action "
            f"can point it at new code and it runs here on the next build.",
        )
    ]


def _check_pull_request_target(triggers: Any, jobs: dict[str, Any]) -> list[Finding]:
    """
    pull_request_target runs with the base repo's secrets and a writable token, on
    purpose, so that a fork's pull request can be labelled or commented on. Checking
    out the pull request's own code under that trigger hands a stranger both.
    """
    if "pull_request_target" not in _trigger_names(triggers):
        return []

    findings: list[Finding] = []
    for job_name, job in jobs.items():
        for i, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            if not uses.startswith("actions/checkout"):
                continue

            ref = str((step.get("with") or {}).get("ref", ""))
            if any(source in ref for source in ("github.event.pull_request.head", "github.head_ref")):
                findings.append(
                    _finding(
                        "critical",
                        "pull_request_target_checkout",
                        f"{job_name}.steps[{i}]",
                        "pull_request_target checks out the pull request's own code. That code "
                        "runs with your secrets and a write token, so any fork can take them. "
                        "Use pull_request, or do not check out the head ref.",
                    )
                )
    return findings


def _trigger_names(triggers: Any) -> list[str]:
    if isinstance(triggers, str):
        return [triggers]
    if isinstance(triggers, list):
        return [str(t) for t in triggers]
    if isinstance(triggers, dict):
        return [str(t) for t in triggers]
    return []


def _check_permissions(workflow: dict[str, Any], jobs: dict[str, Any]) -> list[Finding]:
    if "permissions" in workflow:
        return []
    if all("permissions" in job for job in jobs.values()):
        return []

    return [
        _finding(
            "medium",
            "default_permissions",
            "workflow",
            "No permissions block, so the token gets whatever the repository default is, "
            "which on older repositories is write access to everything. Set the top level "
            "to permissions: contents: read and grant more per job.",
        )
    ]


def _check_secret_in_run(job_name: str, step_index: int, run: str) -> list[Finding]:
    findings: list[Finding] = []
    for expression in _interpolations(run):
        if not expression.startswith("secrets."):
            continue
        if re.search(r"\b(echo|print|printf|cat)\b", run):
            findings.append(
                _finding(
                    "high",
                    "secret_echoed",
                    f"{job_name}.steps[{step_index}]",
                    f"{expression} appears in a step that echoes. Actions masks known secrets "
                    f"in logs, but not once they are transformed, base64'd, or sent somewhere.",
                )
            )
            break
    return findings


def audit_workflow(text: str) -> dict[str, Any]:
    """Audit one workflow file. Returns findings ordered worst first."""
    try:
        workflow = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return {"ok": False, "error": f"could not parse: {error}", "findings": []}

    if not isinstance(workflow, dict):
        return {"ok": False, "error": "not a workflow", "findings": []}

    # "on" is the YAML 1.1 problem everyone meets here: an unquoted on: key parses as
    # the boolean True, so workflow["on"] is missing and workflow[True] is the value.
    triggers = workflow.get("on", workflow.get(True))
    jobs = workflow.get("jobs") or {}
    if not isinstance(jobs, dict):
        jobs = {}

    findings: list[Finding] = []
    findings += _check_pull_request_target(triggers, jobs)
    findings += _check_permissions(workflow, jobs)

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for i, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            if step.get("uses"):
                findings += _check_action_pin(job_name, i, str(step["uses"]))
            run = step.get("run")
            if isinstance(run, str):
                findings += _check_script_injection(job_name, i, run)
                findings += _check_secret_in_run(job_name, i, run)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: order.get(f["level"], 9))

    return {
        "ok": True,
        "findings": findings,
        "counts": {
            level: sum(1 for f in findings if f["level"] == level)
            for level in ("critical", "high", "medium")
        },
        "verdict": "fail" if any(f["level"] in ("critical", "high") for f in findings) else "pass",
    }
