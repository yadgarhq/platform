"""THE BROKER PERMISSIONS THE TEAM-MEMBERSHIP EVICTION RIDES ON (team access stage 7).

`plans/team-access.md` (yadgarhq/docs), stage 7, red 3. iam publishes
`yadgar.iam.user.teams-changed` when a user's team set changes, and the gateway
subscribes to it to evict that user's cached `team_ids` and `is_admin`. Both
directions are already permitted in `chart/values.yaml` (`nats.config.merge.
authorization`). Nothing in this chart changes; this suite PINS the two entries,
and pins each account's permissions whole, so neither can widen unseen.

WHY A PIN AND NOT TRUST. A broker that does not permit a subject refuses the
publish asynchronously, while `async_nats::Client::publish` has already returned
`Ok(())` (iam `src/invalidate.rs`, module comment). So a dropped entry evicts
nothing and returns no error to iam: membership changes would stay cached until
the gateway's TTL, with only iam's event-callback log to say so. The render is
the one place the omission can be caught before deploy.

THE RENDER IS R2, `example/values.yaml` with every `create` true, the render that
emits the broker's `nats-config` ConfigMap. The red case deletes each entry from a
copy of `chart/values.yaml` and renders again.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
ADOPTER_VALUES = REPO / "example" / "values.yaml"
DECLARED_API_VERSIONS = ("cert-manager.io/v1", "gateway.envoyproxy.io/v1alpha1", "postgresql.cnpg.io/v1")

TEAMS_CHANGED = "yadgar.iam.user.teams-changed"
# (user, direction): iam publishes, the gateway subscribes.
PINNED = (("iam", "publish"), ("gateway", "subscribe"))

# `$NATS_PASSWORD` and its siblings render as bare NATS variables, which JSON
# does not allow; quoted before parsing. Nothing else in the file is non-JSON.
NATS_VARIABLE = re.compile(r'(?<!")\$([A-Z_][A-Z0-9_]*)')


def render(chart: Path) -> list[dict]:
    binary = shutil.which("helm")
    assert binary, "helm is not on PATH; install it rather than let this suite pass unrun"
    arguments = [part for group in DECLARED_API_VERSIONS for part in ("--api-versions", group)]
    result = subprocess.run(
        [binary, "template", "platform", str(chart), *arguments, "-f", str(ADOPTER_VALUES)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return [d for d in yaml.safe_load_all(result.stdout) if isinstance(d, dict) and d.get("apiVersion")]


def broker_users(documents: list[dict]) -> dict[str, dict]:
    """The broker's authorization users, by name, from the rendered `nats-config`."""
    configs = [
        d for d in documents
        if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "nats-config"
    ]
    assert len(configs) == 1, f"{len(configs)} nats-config ConfigMaps in the render"
    conf = json.loads(NATS_VARIABLE.sub(r'"$\1"', configs[0]["data"]["nats.conf"]))
    return {user["user"]: user for user in conf["authorization"]["users"]}


def missing_teams_changed(users: dict[str, dict]) -> list[str]:
    """Every pinned (user, direction) whose allow list lacks the subject. PURE."""
    failures = []
    for user, direction in PINNED:
        allow = ((users.get(user) or {}).get("permissions") or {}).get(direction, {}).get("allow") or []
        if TEAMS_CHANGED not in allow:
            failures.append(f"user `{user}` {direction}.allow lacks {TEAMS_CHANGED}: {allow}")
    return failures


def test_red_03_teams_changed_is_in_iams_publish_and_the_gateways_subscribe_allow() -> None:
    assert missing_teams_changed(broker_users(render(CHART))) == []


def with_own_authorization_literal(copy: Path) -> Path:
    """Rewrite the copy's `$natsAuthorization` from the copy's `values.yaml`.

    The render check refuses an `authorization` block that is not the literal in
    `render-checks.yaml` (yaadgaar 597), and `test_the_authorization_literal_matches_values_yaml`
    ties the two together. A chart author who edits the accounts edits both, so
    each red case below does too: the pin here must catch a widening that a
    COORDINATED edit carries past the render check.
    """
    own = yaml.safe_load((copy / "values.yaml").read_text())["nats"]["config"]["merge"]["authorization"]
    checks = copy / "templates" / "render-checks.yaml"
    lines = checks.read_text().splitlines(keepends=True)
    (index,) = [i for i, line in enumerate(lines) if line.startswith("{{- $natsAuthorization := ")]
    literal = json.dumps(own, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    lines[index] = "{{- $natsAuthorization := `" + literal + "` }}\n"
    checks.write_text("".join(lines))
    return copy


def chart_without_entry(destination: Path, occurrence: int) -> Path:
    """A copy of the chart with the `occurrence`-th (0-based) subject line deleted."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy, symlinks=True)
    values = copy / "values.yaml"
    lines = values.read_text().splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line.strip() == f'- "{TEAMS_CHANGED}"']
    assert len(hits) == 2, f"expected the subject twice in chart/values.yaml, found {len(hits)}"
    del lines[hits[occurrence]]
    values.write_text("".join(lines))
    return with_own_authorization_literal(copy)


@pytest.mark.parametrize(
    ("occurrence", "user", "direction"),
    [(0, "iam", "publish"), (1, "gateway", "subscribe")],
    ids=["iam_publish_deleted", "gateway_subscribe_deleted"],
)
def test_red_03_deleting_either_entry_reddens_the_pin(
    tmp_path: Path, occurrence: int, user: str, direction: str
) -> None:
    failures = missing_teams_changed(broker_users(render(chart_without_entry(tmp_path, occurrence))))
    assert len(failures) == 1 and failures[0].startswith(f"user `{user}` {direction}.allow"), failures


# LEAST PRIVILEGE, PINNED WHOLE. The presence pin above passes a broker that also
# lets the gateway publish either iam subject, or that widens either allow list
# to a wildcard: a compromised gateway could then forge the evictions and
# revocations it is meant only to receive. So each account's permissions must
# equal exactly the subjects below. `iam` publishes the two iam subjects and the
# audit subject, and subscribes to its own reply inbox `_INBOX_iam.>` and
# nothing else (audit AU3, ADR-1697, ADR-1698): its outbox relay sends each
# authentication event as a core NATS request and reads the reply there. The
# gateway subscribes to the two iam subjects plus
# `yadgar.project.registry.changed`, and publishes that one subject and nothing
# else (projects refactor stage PX-P, yaadgaar 1079). `audit` subscribes to the
# audit subject alone, publishes nothing, and answers each request it received
# once through `allow_responses`.
SUBJECTS = ["yadgar.iam.credential.revoked", TEAMS_CHANGED]
REGISTRY_CHANGED = "yadgar.project.registry.changed"
AUDIT_SUBJECT = "yadgar.audit.auth.record"
IAM_INBOX = "_INBOX_iam.>"
EXACT_PERMISSIONS = {
    "iam": {"publish": {"allow": [*SUBJECTS, AUDIT_SUBJECT]}, "subscribe": {"allow": [IAM_INBOX]}},
    "gateway": {
        "publish": {"allow": [REGISTRY_CHANGED]},
        "subscribe": {"allow": [*SUBJECTS, REGISTRY_CHANGED]},
    },
    "audit": {
        "publish": {"deny": [">"]},
        "subscribe": {"allow": [AUDIT_SUBJECT]},
        "allow_responses": True,
    },
}


def permission_drift(users: dict[str, dict]) -> list[str]:
    """Every pinned account whose rendered permissions differ from EXACT_PERMISSIONS. PURE."""
    return [
        f"user `{user}` permissions {(users.get(user) or {}).get('permissions')} != {expected}"
        for user, expected in EXACT_PERMISSIONS.items()
        if (users.get(user) or {}).get("permissions") != expected
    ]


def test_each_account_holds_exactly_its_one_direction_on_the_two_subjects() -> None:
    assert permission_drift(broker_users(render(CHART))) == []


def chart_with_values(destination: Path, old: str, new: str) -> Path:
    """A copy of the chart with one exact text replacement in `values.yaml`."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy, symlinks=True)
    values = copy / "values.yaml"
    text = values.read_text()
    assert text.count(old) == 1, f"expected {old!r} once in chart/values.yaml"
    values.write_text(text.replace(old, new))
    return with_own_authorization_literal(copy)


GATEWAY_PUBLISH_ALLOW = (
    f'              publish:\n                allow:\n                  - "{REGISTRY_CHANGED}"\n'
)
IAM_SUBSCRIBE_ALLOW = f'              subscribe:\n                allow:\n                  - "{IAM_INBOX}"\n'
TEAMS_CHANGED_LINE = f'                  - "{TEAMS_CHANGED}"\n'
REGISTRY_CHANGED_LINE = f'                  - "{REGISTRY_CHANGED}"\n'
AUDIT_SUBJECT_LINE = f'                  - "{AUDIT_SUBJECT}"\n'


@pytest.mark.parametrize(
    ("old", "new", "user"),
    [
        (
            GATEWAY_PUBLISH_ALLOW,
            GATEWAY_PUBLISH_ALLOW + TEAMS_CHANGED_LINE,
            "gateway",
        ),
        (GATEWAY_PUBLISH_ALLOW, '              publish:\n                deny: ">"\n', "gateway"),
        (
            REGISTRY_CHANGED_LINE + "              subscribe:\n                allow:\n"
            + '                  - "yadgar.iam.credential.revoked"',
            '                  - "yadgar.project.>"\n              subscribe:\n                allow:\n'
            + '                  - "yadgar.iam.credential.revoked"',
            "gateway",
        ),
        (IAM_SUBSCRIBE_ALLOW, IAM_SUBSCRIBE_ALLOW + TEAMS_CHANGED_LINE, "iam"),
        (
            f'                  - "yadgar.iam.credential.revoked"\n{TEAMS_CHANGED_LINE}{AUDIT_SUBJECT_LINE}'
            "              subscribe:",
            '                  - "yadgar.iam.>"\n' + AUDIT_SUBJECT_LINE + "              subscribe:",
            "iam",
        ),
        (
            f'                  - "yadgar.iam.credential.revoked"\n{TEAMS_CHANGED_LINE}{REGISTRY_CHANGED_LINE}',
            '                  - "yadgar.>"\n',
            "gateway",
        ),
    ],
    ids=[
        "gateway_may_also_publish_teams_changed",
        "gateway_publish_closed_again",
        "gateway_publish_wildcard",
        "iam_may_subscribe",
        "iam_publish_wildcard",
        "gateway_subscribe_wildcard",
    ],
)
def test_a_widened_permission_reddens_the_pin(tmp_path: Path, old: str, new: str, user: str) -> None:
    drift = permission_drift(broker_users(render(chart_with_values(tmp_path, old, new))))
    assert len(drift) == 1 and drift[0].startswith(f"user `{user}` permissions"), drift


# ── AUDIT AU3: WHO MAY TOUCH THE AUDIT SUBJECT AND IAM'S REPLY INBOX ──────────
# `plans/the-audit-module.md` (yadgarhq/docs) § AU3, ADR-1697, ADR-1698. iam's
# outbox relay sends each authentication event as a core NATS request on
# `yadgar.audit.auth.record` with the inbox prefix `_INBOX_iam`, and deletes the
# outbox row when the reply arrives. So a forged request writes a false row, and
# a forged reply deletes a row `audit-db` never stored. The pins below read the
# grants over EVERY user the render carries, through a NATS subject matcher, so a
# fourth account that can reach either subject reddens here by name, and not
# only a change to the three accounts `EXACT_PERMISSIONS` names.
#
# THE MATCHER FOLLOWS nats-server 2.14.6. A token `*` matches one token and a
# final `>` matches one or more. A direction with no `allow` list permits every
# subject; with one, only the subjects it matches. A `deny` match always wins.
# `deny` and `allow` may each be one string or a list. `allow_responses` is not
# a publish grant: it lets a subscriber answer one reply per request it received
# (nats-server `server/const.go:226-232`), and that is how a reply reaches iam.
AUDIT_PROBE = AUDIT_SUBJECT
INBOX_PROBE = "_INBOX_iam.x.y"


def subject_matches(pattern: str, subject: str) -> bool:
    """True when the NATS subject `pattern` matches the literal `subject`. PURE."""
    wanted, given = pattern.split("."), subject.split(".")
    for index, token in enumerate(wanted):
        if token == ">":
            return index == len(wanted) - 1 and len(given) > index
        if index >= len(given) or (token != "*" and token != given[index]):
            return False
    return len(wanted) == len(given)


def as_list(value) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def permits(user: dict, direction: str, subject: str) -> bool:
    """True when `user`'s rendered permissions let it `direction` on `subject`. PURE."""
    grant = (user.get("permissions") or {}).get(direction)
    if grant is None:
        return True
    if isinstance(grant, (str, list)):
        grant = {"allow": grant}
    if any(subject_matches(pattern, subject) for pattern in as_list(grant.get("deny"))):
        return False
    if "allow" not in grant:
        return True
    return any(subject_matches(pattern, subject) for pattern in as_list(grant.get("allow")))


def holders(users: dict[str, dict], direction: str, subject: str) -> list[str]:
    """Every user that may `direction` on `subject`, sorted. PURE."""
    return sorted(name for name, user in users.items() if permits(user, direction, subject))


def audit_grant_drift(users: dict[str, dict]) -> list[str]:
    """Every way the rendered users break AU3's grant rule. PURE."""
    expected = (
        ("publish", AUDIT_PROBE, ["iam"]),
        ("subscribe", AUDIT_PROBE, ["audit"]),
        ("subscribe", INBOX_PROBE, ["iam"]),
        ("publish", INBOX_PROBE, []),
    )
    return [
        f"{direction} {subject}: {holders(users, direction, subject)} != {who}"
        for direction, subject, who in expected
        if holders(users, direction, subject) != who
    ]


@pytest.mark.parametrize(
    ("pattern", "subject", "expected"),
    [
        (AUDIT_SUBJECT, AUDIT_SUBJECT, True),
        ("yadgar.audit.*.record", AUDIT_SUBJECT, True),
        ("yadgar.>", AUDIT_SUBJECT, True),
        (">", AUDIT_SUBJECT, True),
        ("yadgar.audit", AUDIT_SUBJECT, False),
        ("yadgar.audit.auth.record.x", AUDIT_SUBJECT, False),
        (IAM_INBOX, INBOX_PROBE, True),
        (IAM_INBOX, "_INBOX_iam", False),
        ("_INBOX.>", INBOX_PROBE, False),
        ("*", AUDIT_SUBJECT, False),
    ],
)
def test_the_subject_matcher_follows_nats(pattern: str, subject: str, expected: bool) -> None:
    assert subject_matches(pattern, subject) is expected


@pytest.mark.parametrize(
    ("permissions", "expected"),
    [
        ({}, True),
        ({"publish": {"deny": ">"}}, False),
        ({"publish": {"deny": [">"]}}, False),
        ({"publish": {"allow": [AUDIT_SUBJECT]}}, True),
        ({"publish": {"allow": ["yadgar.iam.>"]}}, False),
        ({"publish": {"allow": [">"], "deny": [AUDIT_SUBJECT]}}, False),
        ({"publish": [AUDIT_SUBJECT]}, True),
        ({"subscribe": {"allow": [AUDIT_SUBJECT]}}, True),
        ({"publish": {"deny": [">"]}, "allow_responses": True}, False),
    ],
    ids=[
        "no-block-permits-all", "deny-scalar", "deny-list", "allow-hit", "allow-miss",
        "deny-wins", "bare-list-is-allow", "other-direction-open", "allow-responses-is-not-publish",
    ],
)
def test_permits_reads_a_grant_as_nats_does(permissions: dict, expected: bool) -> None:
    assert permits({"permissions": permissions}, "publish", AUDIT_SUBJECT) is expected


def test_the_audit_account_is_subscribe_only_and_answers_through_allow_responses() -> None:
    users = broker_users(render(CHART))
    assert users["audit"]["permissions"] == {
        "publish": {"deny": [">"]},
        "subscribe": {"allow": [AUDIT_SUBJECT]},
        "allow_responses": True,
    }, users["audit"]


def test_only_iam_publishes_and_only_audit_reads_the_audit_subject_and_no_one_forges_a_reply() -> None:
    assert audit_grant_drift(broker_users(render(CHART))) == []


AUDIT_BLOCK_PUBLISH = '              publish:\n                deny:\n                  - ">"\n'
GATEWAY_SUBSCRIBE_TAIL = REGISTRY_CHANGED_LINE + "          - user: audit\n"


@pytest.mark.parametrize(
    ("old", "new", "drift"),
    [
        # An extra publish grant: the gateway may also publish the audit subject.
        (GATEWAY_PUBLISH_ALLOW, GATEWAY_PUBLISH_ALLOW + AUDIT_SUBJECT_LINE, f"publish {AUDIT_PROBE}"),
        # An extra publish grant: `audit` may publish into iam's inbox, so it can forge a reply.
        (
            AUDIT_BLOCK_PUBLISH,
            f'              publish:\n                allow:\n                  - "{IAM_INBOX}"\n',
            f"publish {INBOX_PROBE}",
        ),
        # A missing inbox grant: iam's relay never reads a reply, so it acks nothing.
        (IAM_SUBSCRIBE_ALLOW, '              subscribe:\n                deny: ">"\n', f"subscribe {INBOX_PROBE}"),
        # A wider inbox grant: the gateway may read iam's replies.
        (
            GATEWAY_SUBSCRIBE_TAIL,
            REGISTRY_CHANGED_LINE + '                  - "_INBOX_iam.>"\n' + "          - user: audit\n",
            f"subscribe {INBOX_PROBE}",
        ),
    ],
    ids=["gateway_publishes_audit", "audit_publishes_inbox", "iam_inbox_missing", "gateway_reads_inbox"],
)
def test_a_wrong_audit_grant_reddens_the_audit_pin(tmp_path: Path, old: str, new: str, drift: str) -> None:
    users = broker_users(render(chart_with_values(tmp_path, old, new)))
    failures = audit_grant_drift(users)
    assert len(failures) == 1 and failures[0].startswith(drift), failures
