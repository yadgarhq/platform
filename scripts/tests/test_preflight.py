"""THE PROBE JOBS' GATES: each phase's probe set, the denominator it asserts, and the tie.

TWO JOBS, AND EACH ASSERTS ITS OWN DENOMINATOR. The PRE-INSTALL preflight carries
cert-manager, KEDA and mariadb-operator. The POST-INSTALL `envoy-gateway-probe`
carries Envoy Gateway alone, because a pre-install probe of it cannot go red:
`Accepted=True` on a GatewayClass is a condition already persisted in etcd and stays
there with the controller at zero replicas, and on a fresh install the class the
probe binds to does not exist yet. The two sets are DISJOINT and
`test_the_two_probe_jobs_own_disjoint_object_sets` asserts it, because every gate
below that says "the preflight" would silently mean both the day they overlapped.


WHAT THE PREFLIGHT IS FOR, AND WHAT THE RENDER CHECK CANNOT DO. A render check
answers "is this API registered on the target"; it NEVER answers "is a controller
running". A cluster carrying cert-manager's CRDs with no cert-manager pod renders,
installs, and then hangs forever on Certificates that never go Ready. The preflight
Job covers that second half: it probes each operator by an ACTION only that
operator's controller performs, waits a bounded time, cleans up, and ASSERTS the
number of operators it probed against the number of pre-install probes its values
enable.

EVERY PROBE'S DEFAULT IS TIED TO THE TOGGLE THAT RENDERS WHAT IT PROBES, AND NO
PROBE DEFAULTS TRUE ON ITS OWN. A diagnostic for a prerequisite this install does
not use must not run: a probe for an operator whose objects this install renders
none of proves nothing and can only fail for the wrong reason. So each
`preflight.probes.<operator>` key is UNSET in `values.yaml` and the template
resolves it.

AND THE UNSET TEST CANNOT BE SPRIG'S `default`. `default` treats `false` AS EMPTY —
it returns its fallback for `false` exactly as it does for an absent key — so a
`default` chain cannot tell an unset key from an explicit `false`, and the
false-direction override silently does not exist. The template uses `hasKey`, and
`test_implementing_the_tie_with_sprigs_default_reddens_the_override_gate` is the
mutation that proves it.

THE RENDERS THIS SUITE TAKES ITS COUNTS OVER, named as the plan names them, because
a count means nothing without the render it is taken over:

  R1  the chart's own shipped `values.yaml`, bare. Every `create` toggle is false,
      so every probe resolves false and NO Job renders at all.
  R2  `example/values.yaml` — every `platform.*.create` true, every
      `preflight.probes.*` key left UNSET so the tie resolves it. One probe:
      cert-manager.
  R3  R2 with whatever the case needs stated explicitly. R3 IS A FAMILY rather than
      one render, so every case below NAMES ITS VARIANT in its docstring.

R2 CARRIES THE POST-INSTALL PROBE TOO, because `gatewayListener.create` is true
there and `probes.envoyGateway` ties to it — one probe in each Job, one denominator
each.

WHAT THIS SUITE DOES NOT PROVE, stated so nobody reads more into a green run. Every
assertion here is taken over `helm template` output. That the probes actually go
red against a cluster whose operator is scaled to zero is a RUN-TIME verdict, and
the plan this chart is built from defers it to the bare-install proof. Nothing here
may be reported as proving it.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import textwrap
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
README = REPO / "README.md"
ADOPTER_VALUES = REPO / "example" / "values.yaml"

# ── EVERY GROUP THE CHART'S RENDER CHECKS ASK FOR ────────────────────────────
# ONE ENTRY PER CHECK THE CHART DECLARES, AND A LITERAL RATHER THAN A LIST READ
# OFF THE CHART. `fail` aborts the WHOLE render at the FIRST failing check and
# names only that one, so a render here that omits a group is refused for THAT
# check's reason before the objects this suite counts exist at all — which is how
# every case in this file went red the day the second check landed. Deriving the
# tuple from `test_render_checks.py`'s `declared_checks` would follow a check
# DELETED from the chart, so these renders would keep passing over one fewer group
# and stop discriminating at the moment the checks stopped existing.
#
# `test_render_checks.py` owns the count of what the chart declares; this is the
# independent restatement that disagrees with it when somebody moves one and not
# the other.
DECLARED_API_VERSIONS = ("cert-manager.io/v1", "gateway.envoyproxy.io/v1alpha1", "postgresql.cnpg.io/v1")

# `--api-versions <group>` for each of them, spliced into every render below.
API_VERSIONS = tuple(
    part for group in DECLARED_API_VERSIONS for part in ("--api-versions", group)
)

# The RoleBinding's subject carries `{{ .Release.Namespace }}`, and a subject in the
# wrong namespace grants the Role to NOBODY. Rendering into a named namespace is
# what lets the wiring gate compare the subject against something.
RELEASE_NAMESPACE = "yadgar"

# ── THE EXPECTED NUMBERS, AND THEY ARE LITERALS ──────────────────────────────
# Derived from the thing under test they would agree with whatever it happens to
# be and detect nothing.

# R1. Every `create` toggle is false, so every probe resolves false, so no Job.
EXPECTED_PROBES_AT_R1 = 0

# AND A SECOND ZERO, WHICH MEANS SOMETHING ELSE. The line above counts PROBES; this
# one counts the OBJECTS the preflight renders. They are both zero at R1 and they
# are not the same claim: step 5b adds a probe and the first may move while the
# second must not. One literal serving both would let the object assertion follow a
# probe count it has nothing to do with.
EXPECTED_PREFLIGHT_OBJECTS_AT_R1 = 0

# R2. cert-manager ALONE: `probes.keda` and `probes.mariadb` resolve false when
# `platform` renders alone, because a subchart cannot read a sibling chart's key
# and this chart renders neither a ScaledObject nor a MariaDB CR.
EXPECTED_PROBES_AT_R2 = 1
EXPECTED_OPERATORS_AT_R2 = ["cert-manager"]

# ── THE POST-INSTALL JOB, WHOSE NUMBERS ARE ITS OWN ──────────────────────────
# A SEPARATE DENOMINATOR RATHER THAN A FOURTH ENTRY IN THE ONE ABOVE. The two Jobs
# run in different phases and each counts only what its own phase enables, so a
# probe counted by the wrong Job is a Job reporting a pass over a number that was
# never its own.
#
# ONE PROBE AT R2, because `gatewayListener.create` is true there and
# `probes.envoyGateway` ties to it. ZERO at R1, where that toggle is false — and at
# R1 no Job renders at all, exactly as the pre-install one does not.
EXPECTED_POST_INSTALL_PROBES_AT_R2 = 1
EXPECTED_POST_INSTALL_OPERATORS_AT_R2 = ["envoy-gateway"]
EXPECTED_POST_INSTALL_OBJECTS_AT_R1 = 0

# The probe's own triple: `create`, `get` and `delete` on GATEWAYS and on the
# probe's own ENVOYPROXY, and nothing else. DIFFERENT KINDS from the preflight
# Role's, which is why this Job has a triple rather than sharing one. The
# EnvoyProxy is the probe's own because `edge`'s pins a nodePort the edge Service
# already holds (ledger 1189).
POST_INSTALL_PROBE_RULES = {
    "envoy-gateway": {
        "gateway.networking.k8s.io": ["gateways"],
        "gateway.envoyproxy.io": ["envoyproxies"],
    }
}
# SPLIT BY VERB. `create` cannot be narrowed by name — the authorizer runs before
# the body is decoded — so it stands alone and unnamed; `get` and `delete` CAN, so
# they are NAMED to the probe's own objects. Unnamed, they would let the probe's
# identity delete the edge's own Gateway and EnvoyProxy in the same namespace.
POST_INSTALL_UNNAMED_VERBS = ["create"]
POST_INSTALL_PROBE_NAME = "envoy-gateway-probe"
EXPECTED_POST_INSTALL_PROBE_OBJECTS_AT_R2 = 4  # the Job, and its SA, Role and RoleBinding

# R3 with `probes.keda` and `probes.mariadb` true — the variant step 4's KEDA and
# mariadb cases need, because under the probe-default rule those two resolve false
# when `platform` renders alone and a case built at R2 would never run them.
EXPECTED_PROBES_AT_R3_BOTH = 3
EXPECTED_OPERATORS_AT_R3_BOTH = ["cert-manager", "keda", "mariadb-operator"]

# The probe/toggle agreement test at R2, FROM STEP 5b. TWO pairs —
# `probes.certManager` against the three toggles that render what it probes, and
# `probes.envoyGateway` against `gatewayListener.create` — plus the two
# default-false assertions for `probes.keda` and `probes.mariadb`. The register's
# row is qualified "R2 at step 4" and "R2 from step 5b", and this is the second of
# those two numbers.
EXPECTED_AGREEMENT_PAIRS_AT_R2 = 2
# `probes.prometheus` joins them (ADR-0820): the module ScaledObjects that need
# Prometheus are sibling charts' objects, so nothing here can resolve its tie.
# `probes.cnpg` joins them too (yaadgaar 1131): the CNPG `Cluster` is the `-db`
# charts' object, and this chart renders none.
EXPECTED_DEFAULT_FALSE_PROBES = ["cnpg", "keda", "mariadb", "prometheus"]

# The explicit-`true` outcomes from step 5b: `probes.keda` and `probes.mariadb`
# HONOURED, `probes.certManager` and `probes.envoyGateway` REFUSED beside their own
# false toggles. The honoured number does NOT move with this step — the fourth probe
# ties to one of this chart's own toggles, so its explicit `true` is refused rather
# than honoured.
EXPECTED_HONOURED_EXPLICIT_TRUES = 4
EXPECTED_REFUSED_EXPLICIT_TRUES = 2

# The explicit-`false` override, and only where it DISCRIMINATES. `probes.keda` and
# `probes.mariadb` cannot: their tie is the hard constant false, so an explicit
# `false` and the broken Sprig-`default` produce the SAME observation. The two whose
# ties resolve TRUE at R2 can tell them apart — `probes.certManager` and, from step
# 5b, `probes.envoyGateway`.
EXPECTED_DISCRIMINATING_OVERRIDES = 2

# The preflight Role's verb set, as the plan states it: `create`, `get` and
# `delete`, and NEVER `list`. A different verb set on a different kind from the
# bootstrap triple's, which is why the preflight gets its own triple rather than
# sharing that one.
THE_PROBE_VERBS = ["create", "delete", "get"]

# THE ONE OBJECT A PROBE DELETES THAT IT NEVER CREATED: the Secret cert-manager
# writes for the probe Certificate (ledger 1193). The probe needs `get` and
# `delete` on it and never `create`, and it knows the name — so the rule is NAMED
# with `resourceNames`, which `get` and `delete` honour, and carries two verbs
# rather than the three above.
THE_NAMED_PROBE_VERBS = ["delete", "get"]

# THE KINDS A PROBE ONLY DRY-RUNS (`?dryRun=All`): nothing is persisted, so nothing
# is read back or deleted, and the one verb they need is `create` (yaadgaar 1179).
THE_DRY_RUN_VERBS = ["create"]
DRY_RUN_KINDS = [("k8s.mariadb.com", "mariadbs"), ("postgresql.cnpg.io", "clusters")]
DRY_RUN_GROUPS = {"k8s.mariadb.com", "postgresql.cnpg.io"}
NAMED_PROBE_RULES = {"cert-manager": {"": ["secrets"]}}
# `preflight.probeName` at the chart's own values: the name the probe gives every
# object it makes, and the one name the Secret rule above may carry.
PROBE_NAME = "preflight-probe"

# Which API groups each probe's action needs, read as the mapping the Role must
# carry. KEDA needs two: its own group for the ScaledObject and `apps` for the
# Deployment the ScaledObject scales.
PROBE_RULES = {
    "cert-manager": {"cert-manager.io": ["certificates", "issuers"]},
    "keda": {"apps": ["deployments"], "keda.sh": ["scaledobjects"]},
    "mariadb-operator": {"k8s.mariadb.com": ["mariadbs"]},
    "cloudnative-pg": {"postgresql.cnpg.io": ["clusters"]},
}

EXPECTED_PREFLIGHT_SERVICE_ACCOUNTS = 1
EXPECTED_PREFLIGHT_ROLES = 1
EXPECTED_PREFLIGHT_ROLE_BINDINGS = 1
EXPECTED_PREFLIGHT_BINDING_SUBJECTS = 1
RBAC_API_GROUP = "rbac.authorization.k8s.io"

PREFLIGHT_JOB = "preflight"

# The post-install Job and its triple all carry this one name. It shares no prefix
# with the preflight's, which is what keeps `preflight_objects` and
# `post_install_probe_objects` disjoint — asserted rather than left to naming luck
# by `test_the_two_probe_jobs_own_disjoint_object_sets`.
POST_INSTALL_PROBE_JOB = "envoy-gateway-probe"

# The two phases this chart renders hooks in.
PRE_INSTALL = "pre-install,pre-upgrade"
POST_INSTALL = "post-install,post-upgrade"

# ── THE RENDERED SCRIPT'S CONTRACT ───────────────────────────────────────────
# Read off the RENDERED script rather than the template source, so a value reaches
# these gates as the value resolves it.

# The list the script iterates, and the denominator it is asserted against. NOT TWO
# INDEPENDENT DERIVATIONS — both resolve from the same `$probes`, and the per-probe
# blocks are GATED on that same list, so the denominator half is separate and the
# list half is not. What the equality catches is the `PROBES` line edited away from
# the count beside it: a probe added to the template that no `probes.*` key enables
# moves the list and not the denominator, which is the register row's own red case.
PROBE_LIST = re.compile(r'^PROBES="(?P<probes>[^"]*)"$', re.MULTILINE)
DENOMINATOR = re.compile(r"^EXPECTED_PROBES=(?P<count>\d+)$", re.MULTILINE)

# THE EQUALITY, AND IT IS ASSERTED TO EXIST RATHER THAN ONLY TO BE CORRECT. A gate
# that reads the two numbers and compares them in Python still passes over a script
# that compares nothing at run time. `^` with no leading whitespace is the
# top-level requirement: inside a function, command substitution and `set -e`
# between them discard the status, which is the trap this chart already carries a
# comment about in `bootstrap-secrets.yaml`.
DENOMINATOR_EQUALITY = re.compile(
    r'^\[ "\$declared" -eq "\$EXPECTED_PROBES" \]', re.MULTILINE
)
PROBED_EQUALITY = re.compile(r'^\[ "\$probed" -eq "\$EXPECTED_PROBES" \]', re.MULTILINE)

# The mariadb probe's three message readings, named by the VALUES KEY that carries
# each one. The strings themselves are read out of `chart/values.yaml` rather than
# repeated here: they were measured off the operator, they live beside the probe
# that uses them, and a second copy in this file would be the one-source defect
# this estate keeps finding.
MARIADB_DENIED_BY = "deniedBy"
MARIADB_VALIDATION = "validationMessage"
MARIADB_UNREACHABLE = "unreachableWebhook"

# The shell variable each reading is assigned to in the rendered script. The gates
# below read the needle OUT OF THE RENDER rather than out of `values.yaml`, so what
# they check is what `grep -qF` is actually handed at run time — after `squote` and
# after the template.
MARIADB_SHELL_VARIABLE = {
    MARIADB_DENIED_BY: "MARIADB_DENIED_BY",
    MARIADB_VALIDATION: "MARIADB_VALIDATION",
    MARIADB_UNREACHABLE: "MARIADB_UNREACHABLE",
}

# THE ORDER THE THREE ARMS ARE READ IN, which the template and `values.yaml` both
# state and which nothing asserted until this list existed. The unreachable reading
# is FIRST, so an absent operator is named as an absent operator; `deniedBy` second,
# which is also what keeps `denied the request` from ever meeting another webhook's
# refusal; `validationMessage` third, whose message presumes the arm above it passed.
MARIADB_ARM_ORDER = [MARIADB_UNREACHABLE, MARIADB_DENIED_BY, MARIADB_VALIDATION]

# ── TWO API-SERVER MESSAGES, AND WHAT IS UNDER TEST IS THE ENCODING ──────────
# THESE ARE TRANSCRIPTIONS, NOT CAPTURES, and this file says so rather than
# letting them read as measured — which is the exact fault the gate below exists
# to catch. The denial is transcribed from the message recorded beside
# `preflight.mariadb.deniedBy` in `chart/values.yaml`; the unreachable one is the
# API server's own wording for a webhook it could not reach.
#
# NEITHER TEXT IS THE ASSERTION. THE ENCODING IS: `metav1.Status.Message` is a
# JSON string, so the `"` the API server writes with `%q` reaches `curl` as `\"`,
# and a needle carrying a literal `"` cannot match one byte of it. So each message
# is trimmed to the part this estate can source. The unreachable one carries no
# request URL: the real message ends in the `Post "https://…": dial tcp …:
# connect: connection refused` that names the webhook's own Service, and no
# response body carrying it was captured here. Leaving an invented URL in would
# make a fixture read as measured, and none of the assertions need it.
MARIADB_DENIAL_MESSAGE = (
    'admission webhook "vmariadb-v1alpha1.kb.io" denied the request: '
    "spec.storage: Invalid value: {}: either storage size or "
    "volumeClaimTemplate must be provided"
)
MARIADB_UNREACHABLE_MESSAGE = (
    'Internal error occurred: failed calling webhook "vmariadb-v1alpha1.kb.io": '
    "failed to call webhook: connect: connection refused"
)

# Which body each reading has to be able to match. `deniedBy` and
# `validationMessage` are two halves of ONE message and share it; the unreachable
# reading is the other body entirely, and a probe whose readings were checked
# against the wrong one would prove nothing about either.
MARIADB_MESSAGE_FOR = {
    MARIADB_DENIED_BY: MARIADB_DENIAL_MESSAGE,
    MARIADB_VALIDATION: MARIADB_DENIAL_MESSAGE,
    MARIADB_UNREACHABLE: MARIADB_UNREACHABLE_MESSAGE,
}

DIGEST_PINNED = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")

# Two for cert-manager (the Issuer and the Certificate it signs), two for KEDA (the
# Deployment and the ScaledObject that scales it), one for mariadb.
EXPECTED_REQUEST_BODIES = 5

# One container on the preflight Job, asserted so the image gate below cannot pass
# by examining an empty list.
EXPECTED_PREFLIGHT_CONTAINERS = 1

# A heredoc body, so the generator-inside-`$( )` trap can be read off the script.
HEREDOC = re.compile(r"<<JSON\s*\n(?P<body>.*?)\n\s*JSON\s*$", re.MULTILINE | re.DOTALL)


def helm(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    # NOT A SKIP, and ADR-0650 is why. Same wording as the three suites beside
    # this one, which made the same decision for the same reason.
    assert binary, (
        "helm is not on PATH. This suite renders the chart, and so does the "
        "`helm lint and render` pre-commit hook — install helm rather than "
        "letting either report a pass it did not earn."
    )
    return subprocess.run([binary, *arguments], capture_output=True, text=True)


def documents_of(stdout: str) -> list[dict]:
    return [
        document
        for document in yaml.safe_load_all(stdout)
        if isinstance(document, dict) and document.get("apiVersion")
    ]


def template(chart: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return helm(
        "template", "platform", str(chart), "--namespace", RELEASE_NAMESPACE, *arguments
    )


def render(chart: Path, *arguments: str) -> list[dict]:
    result = template(chart, *arguments)
    assert result.returncode == 0, result.stderr
    return documents_of(result.stdout)


def defaults_render(chart: Path = CHART) -> list[dict]:
    """R1 — the chart's own shipped values, bare, with no `--api-versions` at all."""
    return render(chart)


def adopter_render(chart: Path = CHART, *arguments: str) -> list[dict]:
    """R2 — `example/values.yaml`, every `preflight.probes.*` key left UNSET."""
    return render(
        chart, *API_VERSIONS, "-f", str(ADOPTER_VALUES), *arguments
    )


def overrides(destination: Path, body: str) -> Path:
    """One R3 variant, written as an overlay on R2 rather than as a second copy.

    R3 IS A FAMILY, NOT ONE RENDER, so each case names its own variant instead of
    a committed file pretending to be the whole family. Layering keeps `example/
    values.yaml` the one source for everything the variant does not change.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(body)
    return destination


def of_kind(documents: list[dict], kind: str) -> list[dict]:
    return [document for document in documents if document.get("kind") == kind]


def name_of(document: dict) -> str:
    return str((document.get("metadata") or {}).get("name"))


def annotations_of(document: dict) -> dict:
    return (document.get("metadata") or {}).get("annotations") or {}


def preflight_objects(documents: list[dict]) -> list[dict]:
    """The PRE-INSTALL preflight's own objects: the Job and the triple that serves it.

    READ OFF THE NAME rather than off the hook annotation, because the hook
    annotation is shared with the bootstrap triple and the two Jobs beside it — and
    because the preflight's own hook shape is itself under test below, so a filter
    written on it would drop exactly the objects whose annotation went wrong.

    THE POST-INSTALL PROBE'S OBJECTS ARE NOT HERE, and that is load-bearing rather
    than a side effect of what they happen to be called. Half the gates in this file
    read "the preflight's objects" and assert exactly one ServiceAccount, one Role
    and one RoleBinding among them; a second triple swept in here would redden them
    all for a reason none of their messages would name.
    `test_the_two_probe_jobs_own_disjoint_object_sets` asserts the separation instead
    of trusting the prefix.
    """
    return [
        document
        for document in documents
        if name_of(document) == PREFLIGHT_JOB or name_of(document).startswith("preflight-")
    ]


def post_install_probe_objects(documents: list[dict]) -> list[dict]:
    """The POST-INSTALL Envoy Gateway probe's objects: its Job and its own triple."""
    return [document for document in documents if name_of(document) == POST_INSTALL_PROBE_JOB]


def post_install_probe_job(documents: list[dict]) -> dict | None:
    jobs = [
        job for job in of_kind(documents, "Job") if name_of(job) == POST_INSTALL_PROBE_JOB
    ]
    return jobs[0] if len(jobs) == 1 else None


def post_install_probe_script(documents: list[dict]) -> str:
    """The shell script the post-install probe Job's single container runs. PURE."""
    job = post_install_probe_job(documents)
    assert job is not None, (
        "the render carries no single post-install probe Job to read a script off"
    )
    containers = (((job.get("spec") or {}).get("template") or {}).get("spec") or {}).get(
        "containers"
    ) or []
    assert len(containers) == 1, (
        f"expected 1 container on the post-install probe Job, found {containers}"
    )
    arguments = containers[0].get("args") or []
    assert len(arguments) == 1, f"expected 1 script argument, found {arguments}"
    return str(arguments[0])


def preflight_job(documents: list[dict]) -> dict | None:
    jobs = [job for job in of_kind(documents, "Job") if name_of(job) == PREFLIGHT_JOB]
    return jobs[0] if len(jobs) == 1 else None


def preflight_script(documents: list[dict]) -> str:
    """The shell script the preflight Job's single container runs. PURE."""
    job = preflight_job(documents)
    assert job is not None, "the render carries no single preflight Job to read a script off"
    containers = (((job.get("spec") or {}).get("template") or {}).get("spec") or {}).get(
        "containers"
    ) or []
    assert len(containers) == 1, f"expected 1 container on the preflight Job, found {containers}"
    arguments = containers[0].get("args") or []
    assert len(arguments) == 1, f"expected 1 script argument, found {arguments}"
    return str(arguments[0])


def probe_list(script: str) -> list[str]:
    match = PROBE_LIST.search(script)
    assert match, "the rendered script declares no PROBES list, so there is nothing to count"
    return match.group("probes").split()


def denominator(script: str) -> int:
    match = DENOMINATOR.search(script)
    assert match, "the rendered script declares no EXPECTED_PROBES, so the list is counted against nothing"
    return int(match.group("count"))


def probe_set_failures(documents: list[dict], expected: list[str]) -> list[str]:
    """The PRE-INSTALL Job's probe set, against its own denominator. PURE."""
    return script_probe_set_failures(preflight_script(documents), expected)


def post_install_probe_set_failures(documents: list[dict], expected: list[str]) -> list[str]:
    """The POST-INSTALL Job's probe set, against ITS own denominator. PURE.

    THE SAME HARDENED CHECK, NOT A SECOND ONE (ADR-0679). Both Jobs derive a list
    from the blocks their template renders and a denominator from the keys their
    phase's values resolve, and both compare the two at the top level — so a
    re-derivation here would be a second implementation of a gate this repository
    has already hardened once, and the two would drift.
    """
    return script_probe_set_failures(post_install_probe_script(documents), expected)


def script_probe_set_failures(script: str, expected: list[str]) -> list[str]:
    """How a rendered probe list disagrees with its own denominator, or with `expected`. PURE.

    THREE CLAIMS, NOT ONE. That the list holds what this render should enable; that
    the denominator equals the list's length; and that the script CARRIES the
    equality that compares them at run time. The third is what stops a gate reading
    two numbers in Python while the Job itself checks nothing.
    """
    failures = []

    found = probe_list(script)
    declared = denominator(script)

    if sorted(found) != sorted(expected):
        failures.append(
            f"expected the probes {sorted(expected)}, the render declares {sorted(found)}"
        )
    if len(found) != declared:
        failures.append(
            f"the rendered probe list holds {len(found)} probes against a denominator "
            f"of {declared}: {found}. The list is built from the blocks the template "
            f"renders and the denominator from the `probes.*` keys the values enable, "
            f"so the two disagreeing means a probe runs that nothing asked for, or a "
            f"key asks for a probe that does not run"
        )
    if declared != len(expected):
        failures.append(
            f"expected a denominator of {len(expected)}, the render declares {declared}"
        )

    if not DENOMINATOR_EQUALITY.search(script):
        failures.append(
            "the rendered script carries no top-level `[ \"$declared\" -eq "
            '"$EXPECTED_PROBES" ]`, so the Job would run whatever list it was given '
            "and report a pass having probed a number nothing checked"
        )
    if not PROBED_EQUALITY.search(script):
        failures.append(
            "the rendered script carries no top-level `[ \"$probed\" -eq "
            '"$EXPECTED_PROBES" ]`, so the Job asserts nothing about how many '
            "operators it actually probed"
        )
    return failures


# ── WHAT EACH LABEL'S PROBE ACTUALLY CREATES (ledger 1054, ADR-0679) ─────────
#
# THE GATES ABOVE READ THE LABEL, NEVER THE BODY. They count the `PROBES=` list and
# compare it with `EXPECTED_PROBES`, which proves the Job runs the probes its
# values ask for BY NAME. Neither reads what the function behind a name POSTs.
# Measured on origin/main: changing the keda body's kind from `ScaledObject` to
# `ScaledJob`, or the cert-manager Certificate body's kind to `Issuer`, left the
# whole suite green (303 passed each time). That is the label-vs-body false green
# ADR-0679 names, the fourth instance of it here.
#
# So this gate follows each label through its `case` arm to the function the
# arm calls, lifts that function, and reads the apiVersion and kind of every
# HEREDOC body it carries, in order. The expected bodies are an INDEPENDENT
# restatement: written here, never read off the template or the values. The
# kind each probe waits on (Certificate, ScaledObject, MariaDB) is the same kind
# `yadgarhq/chart`'s `PROBE_KIND` pairs each probe with
# (`scripts/tests/test_parent_chart.py`). Prometheus POSTs nothing, so it
# expects no body.
PROBE_BODY_KINDS = {
    "cert-manager": [("cert-manager.io/v1", "Issuer"), ("cert-manager.io/v1", "Certificate")],
    "keda": [("apps/v1", "Deployment"), ("keda.sh/v1alpha1", "ScaledObject")],
    "mariadb-operator": [("k8s.mariadb.com/v1alpha1", "MariaDB")],
    "cloudnative-pg": [("postgresql.cnpg.io/v1", "Cluster")],
    "prometheus": [],
    "envoy-gateway": [
        ("gateway.envoyproxy.io/v1alpha1", "EnvoyProxy"),
        ("gateway.networking.k8s.io/v1", "Gateway"),
    ],
}

# Every label the two Jobs can carry, with every probe on. Asserted, so the gate
# cannot pass having followed fewer labels than exist.
EXPECTED_LABELS_FOLLOWED = 6

# `keda) probe_keda ;;`: the label, and the function its arm runs.
PROBE_CASE_ARM = re.compile(r"^[ ]*(?P<label>[a-z][a-z-]*)\) (?P<function>probe_\w+) ;;$", re.MULTILINE)


def lifted_function(script: str, name: str) -> str | None:
    """The whole text of shell function `name`, or None. PURE."""
    match = re.search(
        rf"^(?P<indent>[ ]*){re.escape(name)}\(\) \{{\n(?:.*\n)*?(?P=indent)\}}$",
        script,
        re.MULTILINE,
    )
    return match.group(0) if match else None


def probe_body_failures(job: str, script: str) -> tuple[list[str], int]:
    """Whether each label's function POSTs the bodies that label probes. PURE.

    Returns the failures and how many labels were followed.
    """
    failures = []
    arms = {m.group("label"): m.group("function") for m in PROBE_CASE_ARM.finditer(script)}
    followed = 0
    for label in probe_list(script):
        function = arms.get(label)
        if function is None:
            failures.append(f"{job}: the label {label!r} has no `case` arm that runs a probe function")
            continue
        if label not in PROBE_BODY_KINDS:
            failures.append(f"{job}: no expected bodies are recorded for the label {label!r}")
            continue
        text = lifted_function(script, function)
        if text is None:
            failures.append(f"{job}: {label!r} runs {function}, and the script defines no such function")
            continue
        found = []
        for match in HEREDOC.finditer(text):
            body = json.loads(match.group("body"))
            found.append((body.get("apiVersion"), body.get("kind")))
        if found != PROBE_BODY_KINDS[label]:
            failures.append(
                f"{job}: the label {label!r} runs {function}, which POSTs {found}; a "
                f"{label} probe POSTs {PROBE_BODY_KINDS[label]}. The probe set gate "
                f"counts the label, so it passes whatever this function creates"
            )
        followed += 1
    return failures, followed


def every_probe_on_scripts(chart: Path = CHART) -> dict[str, str]:
    documents = adopter_render(
        chart,
        "--set",
        "preflight.probes.keda=true,preflight.probes.mariadb=true,preflight.probes.prometheus=true,"
        "preflight.probes.cnpg=true",
    )
    return {
        PREFLIGHT_JOB: preflight_script(documents),
        "envoy-gateway-probe": post_install_probe_script(documents),
    }


def all_probe_body_failures(chart: Path = CHART) -> list[str]:
    failures = []
    followed = 0
    for job, script in every_probe_on_scripts(chart).items():
        found, count = probe_body_failures(job, script)
        failures += found
        followed += count
    if followed != EXPECTED_LABELS_FOLLOWED:
        failures.append(
            f"followed {followed} probe labels to their bodies; with every probe on the "
            f"two Jobs carry {EXPECTED_LABELS_FOLLOWED}"
        )
    return failures


def test_each_probe_label_posts_the_kinds_it_probes():
    failures = all_probe_body_failures()
    assert failures == [], "\n".join(failures)


def test_a_probe_body_of_another_kind_reddens_the_body_gate(tmp_path):
    chart = mutated_chart(
        tmp_path, "preflight.yaml",
        '"kind":"ScaledObject",',
        '"kind":"ScaledJob",',
    )
    message = "\n".join(all_probe_body_failures(chart))
    assert "the label 'keda' runs probe_keda, which POSTs" in message, message
    assert "('keda.sh/v1alpha1', 'ScaledJob')" in message, message


def test_a_certificate_body_turned_issuer_reddens_the_body_gate(tmp_path):
    chart = mutated_chart(
        tmp_path, "preflight.yaml",
        '{"apiVersion":"{{ $preflight.certManager.apiVersion }}","kind":"Certificate",',
        '{"apiVersion":"{{ $preflight.certManager.apiVersion }}","kind":"Issuer",',
    )
    message = "\n".join(all_probe_body_failures(chart))
    assert "the label 'cert-manager' runs probe_cert_manager, which POSTs" in message, message


def test_a_label_wired_to_another_probe_reddens_the_body_gate(tmp_path):
    """The label stays, so the probe set gate stays green; the body it runs moves."""
    chart = mutated_chart(
        tmp_path, "preflight.yaml",
        "keda) probe_keda ;;",
        "keda) probe_mariadb ;;",
    )
    message = "\n".join(all_probe_body_failures(chart))
    assert "the label 'keda' runs probe_mariadb, which POSTs [('k8s.mariadb.com/v1alpha1', 'MariaDB')]" in message, message


# ── WHAT EACH LABEL'S PROBE WAITS ON ─────────────────────────────────────────
#
# THE BODY GATE ABOVE READS WHAT A PROBE CREATES, NEVER WHAT IT WAITS ON. A probe
# proves a controller is running only if its `await` reads a condition that
# controller alone writes, on the object THIS run created. Measured on main
# (a3037af): pointing the KEDA probe's await at its own Deployment's `Available`
# — `await "$deployments/$PROBE_NAME" Available True KEDA` — left all 307 tests
# green. A 0-replica Deployment goes Available with no KEDA controller anywhere,
# so that probe would pass on a cluster with no KEDA. FAIL-OPEN.
#
# So this gate follows each label to its function, reads each `await` call, and
# resolves the awaited path to the `create` that made it and the HEREDOC body that
# `create` POSTed. It then compares (apiVersion, kind, condition, status,
# operator) with an independent restatement. The kind comes from the BODY at the
# awaited path, not from the path's spelling, so a path retargeted to another
# object this run created changes the kind the gate reads.
PROBE_AWAITS = {
    "cert-manager": [("cert-manager.io/v1", "Certificate", "Ready", "True", "cert-manager")],
    "keda": [("keda.sh/v1alpha1", "ScaledObject", "Ready", "True|False", "KEDA")],
    "mariadb-operator": [],
    "cloudnative-pg": [],
    "prometheus": [],
    "envoy-gateway": [
        ("gateway.networking.k8s.io/v1", "Gateway", "Programmed", "True", "Envoy Gateway"),
    ],
}

# `name_body=$(cat <<JSON ... JSON`, and `create "<path>" "<collection>" "$name_body"`.
NAMED_HEREDOC = re.compile(
    r"^[ ]*(?P<var>\w+)=\$\(cat <<JSON\s*\n(?P<body>.*?)\n\s*JSON\s*$", re.MULTILINE | re.DOTALL
)
CREATE_WITH_BODY = re.compile(r'^[ ]*create "(?P<path>[^"]+)" "[^"]+" "\$(?P<var>\w+)"\s*$', re.MULTILINE)
AWAIT_LINE = re.compile(r"^[ ]*await\s+(?P<args>.+?)\s*$", re.MULTILINE)


def probe_await_failures(job: str, script: str) -> tuple[list[str], int]:
    """Whether each label's function awaits the condition that label probes. PURE.

    Returns the failures and how many labels were followed.
    """
    failures = []
    arms = {m.group("label"): m.group("function") for m in PROBE_CASE_ARM.finditer(script)}
    followed = 0
    for label in probe_list(script):
        function = arms.get(label)
        text = lifted_function(script, function) if function else None
        if text is None or label not in PROBE_AWAITS:
            failures.append(f"{job}: cannot follow the label {label!r} to a probe function with recorded awaits")
            continue
        bodies = {
            m.group("var"): json.loads(m.group("body")) for m in NAMED_HEREDOC.finditer(text)
        }
        created = {m.group("path"): m.group("var") for m in CREATE_WITH_BODY.finditer(text)}
        found = []
        for match in AWAIT_LINE.finditer(text):
            # shlex expands nothing, so the path keeps its `$var/$PROBE_NAME`
            # spelling, which is how `create` names it too.
            words = shlex.split(match.group("args"), posix=True)
            raw_path, condition, status, operator = words[0], words[1], words[2], words[-1]
            var = created.get(raw_path)
            if var is None or var not in bodies:
                failures.append(
                    f"{job}: the label {label!r} awaits {raw_path}, which {function} did not "
                    f"create with a body, so the condition it reads was not written for this run"
                )
                continue
            body = bodies[var]
            found.append((body.get("apiVersion"), body.get("kind"), condition, status, operator))
        if found != PROBE_AWAITS[label]:
            failures.append(
                f"{job}: the label {label!r} runs {function}, which awaits {found}; a "
                f"{label} probe awaits {PROBE_AWAITS[label]}"
            )
        followed += 1
    return failures, followed


def all_probe_await_failures(chart: Path = CHART) -> list[str]:
    failures = []
    followed = 0
    for job, script in every_probe_on_scripts(chart).items():
        found, count = probe_await_failures(job, script)
        failures += found
        followed += count
    if followed != EXPECTED_LABELS_FOLLOWED:
        failures.append(
            f"followed {followed} probe labels to their awaits; with every probe on the "
            f"two Jobs carry {EXPECTED_LABELS_FOLLOWED}"
        )
    return failures


def test_each_probe_label_awaits_the_condition_its_operator_writes():
    failures = all_probe_await_failures()
    assert failures == [], "\n".join(failures)


# THE THREE SHIPPED MUTATIONS, as (template, old, new). Constants rather than
# literals in each case, because the executed gate at the end of this file sweeps
# the same three (ADR-0645, ADR-0839) and a copy retyped there could drift from
# the one the static gate is measured on.
KEDA_AWAIT_ON_THE_DEPLOYMENT = (
    "preflight.yaml",
    'await "$scaledobjects/$PROBE_NAME" Ready "True|False" KEDA',
    'await "$deployments/$PROBE_NAME" Available True KEDA',
)
CERTIFICATE_AWAIT_ON_ISSUING = (
    "preflight.yaml",
    "await \"$certificates/$PROBE_NAME\" Ready True cert-manager",
    "await \"$certificates/$PROBE_NAME\" Issuing True cert-manager",
)
GATEWAY_AWAIT_ON_EDGE = (
    "envoy-gateway-probe.yaml",
    'await "$gateways/$PROBE_NAME" Programmed',
    'await "$gateways/edge" Programmed',
)


def test_a_keda_await_on_the_deployment_reddens_the_await_gate(tmp_path):
    """The measured fail-open: the KEDA probe waiting on its own Deployment."""
    chart = mutated_chart(tmp_path, *KEDA_AWAIT_ON_THE_DEPLOYMENT)
    message = "\n".join(all_probe_await_failures(chart))
    assert (
        "the label 'keda' runs probe_keda, which awaits "
        "[('apps/v1', 'Deployment', 'Available', 'True', 'KEDA')]"
    ) in message, message


def test_a_certificate_await_on_another_condition_reddens_the_await_gate(tmp_path):
    chart = mutated_chart(tmp_path, *CERTIFICATE_AWAIT_ON_ISSUING)
    message = "\n".join(all_probe_await_failures(chart))
    assert "'Certificate', 'Issuing', 'True', 'cert-manager'" in message, message


def test_an_await_on_an_object_this_run_did_not_create_reddens_the_await_gate(tmp_path):
    chart = mutated_chart(tmp_path, *GATEWAY_AWAIT_ON_EDGE)
    message = "\n".join(all_probe_await_failures(chart))
    assert "the label 'envoy-gateway' awaits $gateways/edge, which probe_envoy_gateway did not create" in message, message


# ── R1 — EVERY PROBE RESOLVES FALSE, SO NO JOB RENDERS AT ALL ────────────────


def test_the_defaults_render_no_preflight_object_at_all():
    """R1: 0 probes, and NOT an enabled preflight that probes nothing.

    `preflight.enabled` defaults TRUE — the one exception to this chart's
    default-false convention, because a diagnostic that is off by default is the
    silent hang it exists to prevent. What keeps R1 empty is the probe-default
    rule: every `create` toggle is false, so every probe resolves false, and a Job
    asserting `probed 0 operators` is the "cannot fail because it examined nothing"
    form this chart refuses to render.
    """
    rendered = preflight_objects(defaults_render())
    assert rendered == [], (
        f"expected {EXPECTED_PREFLIGHT_OBJECTS_AT_R1} preflight objects at the chart's "
        f"defaults, found {len(rendered)}: "
        f"{sorted((document.get('kind'), name_of(document)) for document in rendered)}"
    )


def test_a_create_toggle_true_at_the_defaults_reddens_the_no_job_zero(tmp_path):
    """R1's red case, and it is a VALUES flip: make one probe resolve true.

    `internalCA.create` true is one of the three toggles `probes.certManager` ties
    to, so the probe resolves true and the Job must appear. The render passes
    `--api-versions` because `render-checks.yaml` refuses without it the moment a
    `create` toggle is on — without the flag this case would read that refusal
    instead of the zero it is trying to redden.
    """
    values = overrides(tmp_path / "one-create.yaml", "internalCA:\n  create: true\n")
    rendered = preflight_objects(
        render(CHART, *API_VERSIONS, "-f", str(values))
    )
    assert rendered, (
        "a `create` toggle was turned true at the defaults, its probe should have "
        "resolved true and rendered a preflight Job, and the zero passed anyway"
    )


# ── R2 AND R3 — THE RENDERED PROBE LIST AND ITS DENOMINATOR ──────────────────


def test_the_probe_list_equals_its_denominator_at_the_adopter_values():
    """R2: cert-manager alone, because a subchart cannot read a sibling's key."""
    failures = probe_set_failures(adopter_render(), EXPECTED_OPERATORS_AT_R2)
    assert failures == [], "\n".join(failures)
    assert len(EXPECTED_OPERATORS_AT_R2) == EXPECTED_PROBES_AT_R2


def test_the_probe_list_equals_its_denominator_with_keda_and_mariadb_on(tmp_path):
    """R3 with `probes.keda` and `probes.mariadb` true — the step-4 variant.

    Those two are REQUIRED as explicit trues: `platform` renders neither a
    ScaledObject nor a MariaDB CR, so nothing in this chart can resolve them and
    an adopter's values are the only place the truth can come from.
    """
    values = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    failures = probe_set_failures(
        adopter_render(CHART, "-f", str(values)), EXPECTED_OPERATORS_AT_R3_BOTH
    )
    assert failures == [], "\n".join(failures)
    assert len(EXPECTED_OPERATORS_AT_R3_BOTH) == EXPECTED_PROBES_AT_R3_BOTH


def chart_with_an_unenabled_probe_in_the_job(destination: Path) -> Path:
    """The register row's red case at R2: a probe in the Job no `probes.*` key enables."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    line = 'PROBES="{{ join " " $probes }}"'
    assert line in text, "the PROBES line moved; this red case is now testing nothing"
    job.write_text(text.replace(line, 'PROBES="{{ join " " $probes }} argo-cd"', 1))
    return copy


def test_a_probe_no_key_enables_reddens_the_denominator(tmp_path):
    failures = probe_set_failures(
        adopter_render(chart_with_an_unenabled_probe_in_the_job(tmp_path)),
        EXPECTED_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "a probe nothing enables was added to the Job and the denominator passed"
    assert "holds 2 probes against a denominator of 1" in message, message


def chart_with_a_probe_dropped_from_the_job(destination: Path) -> Path:
    """The register row's red case at R3: a probe dropped while its key stays true."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    line = 'PROBES="{{ join " " $probes }}"'
    assert line in text, "the PROBES line moved; this red case is now testing nothing"
    job.write_text(
        text.replace(line, 'PROBES="{{ join " " (without $probes "keda") }}"', 1)
    )
    return copy


def test_a_probe_dropped_while_its_key_stays_true_reddens_the_denominator(tmp_path):
    values = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    failures = probe_set_failures(
        adopter_render(chart_with_a_probe_dropped_from_the_job(tmp_path), "-f", str(values)),
        EXPECTED_OPERATORS_AT_R3_BOTH,
    )
    message = "\n".join(failures)
    assert failures, "a probe was dropped while its key stayed true and the denominator passed"
    assert "holds 2 probes against a denominator of 3" in message, message


def chart_without_the_denominator_equality(destination: Path) -> Path:
    """The gate's own red case: the run-time comparison deleted from the script."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    equality = '[ "$declared" -eq "$EXPECTED_PROBES" ] || {'
    assert equality in text, "the equality moved; this red case is now testing nothing"
    end = text.index(equality)
    closing = text.index("}\n", end) + len("}\n")
    job.write_text(text[:end] + text[closing:])
    return copy


def test_deleting_the_run_time_equality_reddens_the_probe_set_gate(tmp_path):
    """A gate that reads two numbers in Python still passes over a Job that compares nothing."""
    failures = probe_set_failures(
        adopter_render(chart_without_the_denominator_equality(tmp_path)),
        EXPECTED_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "the run-time equality was deleted and the probe-set gate passed"
    assert "carries no top-level" in message, message


# ── THE PROBE/TOGGLE AGREEMENT ───────────────────────────────────────────────


def agreement_failures(tmp_path: Path) -> list[str]:
    """Every pair, asserted as an EQUALITY across two renders, plus the two constants.

    A PAIR IS NOT ONE OBSERVATION. `probes.certManager` agreeing with its toggles
    at R2 alone is a gate whose one input is its own green case: the probe is true
    and the toggles are true, and a tie hardcoded to `true` passes it. So each pair
    is read at BOTH ends — the toggles true, where the probe must appear, and the
    toggles false, where it must not — and the failure names both keys.
    """
    failures = []
    pairs = 0

    on = probe_list(preflight_script(adopter_render()))
    off_values = overrides(
        tmp_path / "every-cert-toggle-off.yaml",
        "internalCA:\n  create: false\ncertificates:\n  create: false\n"
        "edgeTLS:\n  create: false\n",
    )
    off = preflight_objects(adopter_render(CHART, "-f", str(off_values)))

    if "cert-manager" not in on:
        failures.append(
            "preflight.probes.certManager is unset and `internalCA.create`, "
            "`certificates.create` and `edgeTLS.create` are true, so the probe "
            f"should resolve TRUE; the render declares {on}"
        )
    if off:
        failures.append(
            "preflight.probes.certManager is unset and `internalCA.create`, "
            "`certificates.create` and `edgeTLS.create` are all false, so the probe "
            "should resolve FALSE and no preflight Job should render; found "
            f"{sorted((document.get('kind'), name_of(document)) for document in off)}"
        )
    pairs += 1

    # ── PAIR 2: `probes.envoyGateway` AGAINST `gatewayListener.create` ────────
    # READ AT BOTH ENDS TOO, AND OVER THE POST-INSTALL JOB'S OBJECTS. That probe
    # enables the other Job, so a pair read over the preflight's render would be
    # green whatever the tie did — it would be examining a Job this key does not
    # enable. With the toggle true the probe must appear; with it false NO
    # post-install object may render, because a probe Gateway bound to a
    # GatewayClass this install never made is the failure class the tie exists for.
    post_on = post_install_probe_objects(adopter_render())
    listener_off_values = overrides(
        tmp_path / "gateway-listener-off.yaml", "gatewayListener:\n  create: false\n"
    )
    post_off = post_install_probe_objects(adopter_render(CHART, "-f", str(listener_off_values)))

    if not post_on:
        failures.append(
            "preflight.probes.envoyGateway is unset and `gatewayListener.create` is "
            "true, so the probe should resolve TRUE and the post-install Job should "
            "render; the render carries no object of that name"
        )
    if post_off:
        failures.append(
            "preflight.probes.envoyGateway is unset and `gatewayListener.create` is "
            "false, so the probe should resolve FALSE and no post-install object "
            "should render; found "
            f"{sorted((document.get('kind'), name_of(document)) for document in post_off)}"
        )
    pairs += 1

    for probe in EXPECTED_DEFAULT_FALSE_PROBES:
        operator = {
            "cnpg": "cloudnative-pg",
            "keda": "keda",
            "mariadb": "mariadb-operator",
            "prometheus": "prometheus",
        }[probe]
        if operator in on:
            failures.append(
                f"preflight.probes.{probe} is unset and this chart renders nothing "
                f"{operator} reconciles, so it must resolve FALSE; the render "
                f"declares {on}"
            )

    if pairs != EXPECTED_AGREEMENT_PAIRS_AT_R2:
        failures.append(
            f"expected {EXPECTED_AGREEMENT_PAIRS_AT_R2} probe/toggle pairs at R2, "
            f"examined {pairs}"
        )
    return failures


def test_every_probe_agrees_with_the_toggle_that_renders_what_it_probes(tmp_path):
    """R2 from step 5b: two pairs, plus the two default-false assertions."""
    failures = agreement_failures(tmp_path)
    assert failures == [], "\n".join(failures)


def chart_with_the_tie_hardcoded_true(destination: Path) -> Path:
    """The pair's red case: the tie stops following the toggle it is tied to."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    partial = copy / "templates" / "_preflight.tpl"
    text = partial.read_text()
    line = (
        '{{- $certManager := or $context.Values.internalCA.create '
        "$context.Values.certificates.create $context.Values.edgeTLS.create -}}"
    )
    assert line in text, "the tie moved; this red case is now testing nothing"
    partial.write_text(text.replace(line, "{{- $certManager := true -}}", 1))
    return copy


def test_a_tie_that_stops_following_its_toggle_reddens_the_agreement_gate(tmp_path, monkeypatch):
    """Flip one member of the pair without the other; the failure names both keys."""
    copy = chart_with_the_tie_hardcoded_true(tmp_path)
    off_values = overrides(
        tmp_path / "every-cert-toggle-off.yaml",
        "internalCA:\n  create: false\ncertificates:\n  create: false\n"
        "edgeTLS:\n  create: false\n",
    )
    off = preflight_objects(adopter_render(copy, "-f", str(off_values)))
    assert off, (
        "the tie was hardcoded true, so the probe should have rendered a Job with "
        "every toggle it is tied to false, and the agreement gate saw nothing"
    )


# ── THE TWO OVERRIDE DIRECTIONS, WHICH ARE NOT SYMMETRIC ─────────────────────


def test_an_explicit_false_is_honoured_where_it_discriminates(tmp_path):
    """R3 with `probes.certManager` false; and R3 with `probes.envoyGateway` false.

    THE TWO DISCRIMINATING CASES FROM STEP 5b, and it is two rather than four. An
    explicit `false` is always honoured: losing a diagnostic is a choice an adopter
    is entitled to make. It DISCRIMINATES only where the overridden tie can take the
    other value — `probes.certManager`'s and `probes.envoyGateway`'s both resolve
    TRUE at R2, so an explicit `false` changes the observation. `probes.keda` and
    `probes.mariadb` cannot discriminate at all: their tie is the hard constant
    false, so an explicit `false` and a broken Sprig-`default` produce the SAME
    observation for both.

    EACH IS READ OVER ITS OWN JOB. `certManager` enables the pre-install preflight
    and `envoyGateway` the post-install probe, so one `preflight_objects` call for
    both would report the second probe's override as honoured while the Job it
    enables rendered untouched.
    """
    discriminating = 0
    for probe, objects, other in (
        ("certManager", preflight_objects, post_install_probe_objects),
        ("envoyGateway", post_install_probe_objects, preflight_objects),
    ):
        values = overrides(
            tmp_path / f"{probe}-off.yaml", f"preflight:\n  probes:\n    {probe}: false\n"
        )
        documents = adopter_render(CHART, "-f", str(values))
        rendered = objects(documents)
        assert rendered == [], (
            f"`preflight.probes.{probe}: false` was not honoured — it is the only "
            f"probe its Job carries at this render, so no object of that Job's should "
            f"remain; found "
            f"{sorted((document.get('kind'), name_of(document)) for document in rendered)}"
        )
        # AND THE OTHER JOB IS STILL THERE. Without this the assertion above would
        # also pass over an override that dropped BOTH probes, which is a wider
        # effect than the one being claimed.
        assert other(documents), (
            f"`preflight.probes.{probe}: false` also emptied the other Job's render, "
            f"so this case no longer shows that the override is scoped to one probe"
        )
        discriminating += 1
    assert discriminating == EXPECTED_DISCRIMINATING_OVERRIDES


def chart_with_a_sprig_default_tie(destination: Path) -> Path:
    """The register row's own red case: implement the tie with Sprig's `default`.

    `default` treats `false` AS EMPTY, so the explicit `false` reads as unset and
    the override vanishes — silently, with no message.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    partial = copy / "templates" / "_preflight.tpl"
    text = partial.read_text()
    line = "{{- if hasKey $probes .probe -}}"
    assert line in text, "the `hasKey` test moved; this red case is now testing nothing"
    partial.write_text(
        text.replace(line, "{{- if (index $probes .probe | default false) -}}", 1)
    )
    return copy


def test_implementing_the_tie_with_sprigs_default_reddens_the_override_gate(tmp_path):
    values = overrides(
        tmp_path / "cert-manager-off.yaml", "preflight:\n  probes:\n    certManager: false\n"
    )
    rendered = preflight_objects(
        adopter_render(chart_with_a_sprig_default_tie(tmp_path), "-f", str(values))
    )
    assert rendered, (
        "the tie was implemented with Sprig's `default`, so the explicit `false` "
        "should have read as unset and rendered the probe anyway, and the override "
        "gate saw nothing"
    )


def test_an_explicit_true_is_honoured_for_the_probes_no_sibling_can_resolve(tmp_path):
    """R3 with `probes.keda` true, and R3 with `probes.mariadb` true. OBSERVED, not assumed.

    Honouring is read as the DENOMINATOR MOVING and the operator entering the
    rendered probe list, because the first form of this assertion said only what a
    refusal looks like and nothing about what honouring looks like.
    """
    honoured = 0
    for probe, operator in (
        ("keda", "keda"),
        ("mariadb", "mariadb-operator"),
        ("prometheus", "prometheus"),
        ("cnpg", "cloudnative-pg"),
    ):
        values = overrides(
            tmp_path / f"{probe}-on.yaml", f"preflight:\n  probes:\n    {probe}: true\n"
        )
        script = preflight_script(adopter_render(CHART, "-f", str(values)))
        found = probe_list(script)
        assert operator in found, (
            f"`preflight.probes.{probe}: true` was not honoured: {operator} is absent "
            f"from the rendered probe list {found}. A subchart cannot resolve this "
            f"one from a sibling's key, so the adopter's values are the only place "
            f"the truth can come from"
        )
        assert denominator(script) == EXPECTED_PROBES_AT_R2 + 1, (
            f"`preflight.probes.{probe}: true` left the denominator at "
            f"{denominator(script)}; it should have moved to {EXPECTED_PROBES_AT_R2 + 1}"
        )
        honoured += 1
    assert honoured == EXPECTED_HONOURED_EXPLICIT_TRUES


def chart_with_the_explicit_true_anded_with_the_tie(destination: Path) -> Path:
    """The honoured half's red case: the explicit key ANDed with the default it overrides."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    partial = copy / "templates" / "_preflight.tpl"
    text = partial.read_text()
    line = "{{- if index $probes .probe -}}"
    assert line in text, "the explicit read moved; this red case is now testing nothing"
    partial.write_text(text.replace(line, "{{- if and (index $probes .probe) .tied -}}", 1))
    return copy


def test_anding_the_explicit_true_with_the_tie_reddens_the_honoured_gate(tmp_path):
    values = overrides(tmp_path / "keda-on.yaml", "preflight:\n  probes:\n    keda: true\n")
    script = preflight_script(
        adopter_render(chart_with_the_explicit_true_anded_with_the_tie(tmp_path), "-f", str(values))
    )
    found = probe_list(script)
    assert "keda" not in found, (
        "the explicit `true` was ANDed with the tie it overrides, so the key should "
        f"have been dropped and the denominator stayed at {EXPECTED_PROBES_AT_R2}; "
        f"the render declares {found}"
    )
    assert denominator(script) == EXPECTED_PROBES_AT_R2


REFUSED_EXPLICIT_TRUES = {
    # probe -> (the R3 overlay that turns its own toggle off, the toggle the
    # refusal must also name). BOTH ties are this chart's own, which is what makes
    # the explicit `true` a refusal rather than the only way to enable the probe.
    "certManager": (
        "internalCA:\n  create: false\ncertificates:\n  create: false\n"
        "edgeTLS:\n  create: false\n",
        "internalCA.create",
    ),
    # THE CASE THAT FORCED THE WHOLE RULE. `probes.envoyGateway: true` with
    # `gatewayListener.create: false` is the default adopter install that created a
    # probe Gateway bound to a GatewayClass nothing in the install renders: the
    # apply succeeded and the hook then failed, which is a clean install followed by
    # a failed release.
    "envoyGateway": ("gatewayListener:\n  create: false\n", "gatewayListener.create"),
}


def test_an_explicit_true_beside_its_own_false_toggle_is_refused(tmp_path):
    """R3 with `probes.certManager` true AND its three toggles false; and R3 with
    `probes.envoyGateway` true AND `gatewayListener.create` false.

    THIS IS THE FAILURE CLASS THE PROBE-DEFAULT RULE EXISTS FOR, not an escape
    hatch: a probe for an operator whose objects this install renders none of
    proves nothing and can only fail for the wrong reason. It is REFUSED rather
    than blessed, and the refusal names BOTH keys — a refusal naming one leaves the
    reader to guess which side to change.

    "R2 with one thing changed" cannot express either variant: at R2 each probe's
    own toggle is true and the probe is HONOURED.
    """
    refused = 0
    for probe, (toggles_off, toggle) in REFUSED_EXPLICIT_TRUES.items():
        values = overrides(
            tmp_path / f"{probe}-true-toggle-false.yaml",
            toggles_off + f"preflight:\n  probes:\n    {probe}: true\n",
        )
        result = template(CHART, *API_VERSIONS, "-f", str(ADOPTER_VALUES), "-f", str(values))
        assert result.returncode != 0, (
            f"`preflight.probes.{probe}: true` beside `{toggle}` false rendered "
            f"cleanly; it must be refused, because the probe would create objects "
            f"for an operator this install renders nothing for"
        )
        assert f"preflight.probes.{probe}" in result.stderr, result.stderr
        assert toggle in result.stderr, result.stderr
        refused += 1
    assert refused == EXPECTED_REFUSED_EXPLICIT_TRUES


def chart_whose_refusal_names_one_key(destination: Path) -> Path:
    """The refusal's red case: a message naming the probe and not the toggle."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    partial = copy / "templates" / "_preflight.tpl"
    text = partial.read_text()
    opening = text.index("{{- fail (printf (join")
    closing = text.index(".probe .owner) -}}", opening) + len(".probe .owner) -}}")
    partial.write_text(
        text[:opening]
        + '{{- fail (printf "platform: preflight.probes.%s is refused here." .probe) -}}'
        + text[closing:]
    )
    return copy


def test_a_refusal_that_names_one_key_reddens_the_refusal_gate(tmp_path):
    values = overrides(
        tmp_path / "cert-manager-true-toggles-false.yaml",
        "internalCA:\n  create: false\ncertificates:\n  create: false\n"
        "edgeTLS:\n  create: false\n"
        "preflight:\n  probes:\n    certManager: true\n",
    )
    result = template(
        chart_whose_refusal_names_one_key(tmp_path),
        *API_VERSIONS,
        "-f",
        str(ADOPTER_VALUES),
        "-f",
        str(values),
    )
    assert result.returncode != 0, result.stdout
    assert "internalCA.create" not in result.stderr, (
        "the refusal was rewritten to name one key and it still named the toggle, "
        "so this red case is testing nothing"
    )


# ── THE PREFLIGHT'S OWN RBAC TRIPLE ──────────────────────────────────────────


def rbac_failures(
    documents: list[dict],
    expected: list[str],
    objects=preflight_objects,
    job_of=preflight_job,
    rules_for: dict | None = None,
    job_name: str = PREFLIGHT_JOB,
    named_rules_for: dict | None = None,
    unnamed_verbs: list[str] = THE_PROBE_VERBS,
    named_resource: str = PROBE_NAME,
) -> list[str]:
    """Every way a probe Job's RBAC widens, or stops being wired to its own Job. PURE.

    PARAMETERISED RATHER THAN COPIED, and the four arguments are the only things
    that differ between the two triples. ADR-0679 says a matcher a sibling gate has
    hardened is copied rather than re-derived; here the sibling is in this same file
    and a copy would be two implementations of one check, drifting apart at the
    first mutation either one learns to catch. The defaults are the pre-install
    preflight's, so every existing call site reads as it did.

    THE WIRING, NOT A CENSUS. An earlier gate in this repository counted objects and
    three mutations walked through it green — the worst being a `roleRef` pointed at
    the built-in `ClusterRole/cluster-admin`, which renders NO object at all, so an
    object count stays exactly where it was while the identity becomes cluster-admin.
    So the terms are compared AGAINST EACH OTHER, off the render:

      - `roleRef` names `Role` in `rbac.authorization.k8s.io`, and its `name` is the
        Role this render produced.
      - the binding carries one subject, and it is the ServiceAccount this render
        produced, in the namespace this render was made for.
      - the Job's `serviceAccountName` is that same ServiceAccount.

    BY LENGTH AS WELL AS BY CONTENT on the verbs, because a verb ADDED later has to
    turn this red and a subset check would not.
    """
    failures = []
    mine = objects(documents)

    cluster_scoped = of_kind(mine, "ClusterRole") + of_kind(mine, "ClusterRoleBinding")
    if cluster_scoped:
        failures.append(
            f"expected 0 cluster-scoped RBAC objects from {job_name}, found "
            f"{len(cluster_scoped)}: {sorted(name_of(document) for document in cluster_scoped)}"
        )

    accounts = of_kind(mine, "ServiceAccount")
    if len(accounts) != EXPECTED_PREFLIGHT_SERVICE_ACCOUNTS:
        failures.append(
            f"expected {EXPECTED_PREFLIGHT_SERVICE_ACCOUNTS} {job_name} "
            f"ServiceAccount, found {len(accounts)}: "
            f"{sorted(name_of(account) for account in accounts)}"
        )
    identity = name_of(accounts[0]) if len(accounts) == 1 else None

    roles = of_kind(mine, "Role")
    if len(roles) != EXPECTED_PREFLIGHT_ROLES:
        failures.append(
            f"expected {EXPECTED_PREFLIGHT_ROLES} {job_name} Role, found "
            f"{len(roles)}: {sorted(name_of(role) for role in roles)}"
        )
    role_name = name_of(roles[0]) if len(roles) == 1 else None

    bindings = of_kind(mine, "RoleBinding")
    if len(bindings) != EXPECTED_PREFLIGHT_ROLE_BINDINGS:
        failures.append(
            f"expected {EXPECTED_PREFLIGHT_ROLE_BINDINGS} {job_name} RoleBinding, "
            f"found {len(bindings)}: {sorted(name_of(binding) for binding in bindings)}"
        )

    for binding in bindings:
        reference = binding.get("roleRef") or {}
        if reference.get("kind") != "Role" or reference.get("apiGroup") != RBAC_API_GROUP:
            failures.append(
                f"{name_of(binding)}: expected roleRef "
                f"{{'apiGroup': {RBAC_API_GROUP!r}, 'kind': 'Role'}}, found "
                f"{{'apiGroup': {reference.get('apiGroup')!r}, 'kind': "
                f"{reference.get('kind')!r}}}. A ClusterRole here binds this identity "
                f"in EVERY namespace, and a built-in one renders no object for any "
                f"census to see"
            )
        if role_name is None:
            failures.append(
                f"{name_of(binding)}: the render carries no single {job_name} Role, so "
                f"roleRef.name {reference.get('name')!r} was compared against nothing"
            )
        elif reference.get("name") != role_name:
            failures.append(
                f"{name_of(binding)}: expected roleRef.name to be the rendered Role's "
                f"name {role_name!r}, found {reference.get('name')!r}"
            )

        subjects = binding.get("subjects") or []
        if len(subjects) != EXPECTED_PREFLIGHT_BINDING_SUBJECTS:
            failures.append(
                f"{name_of(binding)}: expected "
                f"{EXPECTED_PREFLIGHT_BINDING_SUBJECTS} subject, found {subjects}"
            )
            continue
        if identity is None:
            failures.append(
                f"{name_of(binding)}: the render carries no single {job_name} "
                f"ServiceAccount, so the subject {subjects[0]} was compared against nothing"
            )
            continue
        wanted = {"kind": "ServiceAccount", "name": identity, "namespace": RELEASE_NAMESPACE}
        if subjects[0] != wanted:
            failures.append(
                f"{name_of(binding)}: expected the subject to be the rendered "
                f"ServiceAccount {wanted}, found {subjects[0]}"
            )

    job = job_of(documents)
    if job is None:
        failures.append(f"the render carries no single {job_name} Job to check an identity on")
    else:
        pod = ((job.get("spec") or {}).get("template") or {}).get("spec") or {}
        runs_as = pod.get("serviceAccountName")
        if identity is None:
            failures.append(
                f"the render carries no single {job_name} ServiceAccount, so the Job's "
                f"serviceAccountName {runs_as!r} was compared against nothing"
            )
        elif runs_as != identity:
            failures.append(
                f"{job_name}: expected serviceAccountName to be the rendered "
                f"ServiceAccount {identity!r}, found {runs_as!r}. A Job left on another "
                f"account runs as an identity this Role was never bound to, and every "
                f"request it makes answers 403"
            )

    if role_name is None:
        return failures

    wanted_rules = {}
    for operator in expected:
        for group, resources in (rules_for or PROBE_RULES)[operator].items():
            wanted_rules.setdefault(group, set()).update(resources)

    # NAMED RULES ARE THE SECOND SHAPE, and they are held to a tighter one: exactly
    # `get` and `delete`, and `resourceNames` exactly the probe's own name. A named
    # rule that gained `create`, or lost its names, is a Role that can read or
    # delete every object of that kind in the namespace.
    named = NAMED_PROBE_RULES if named_rules_for is None else named_rules_for
    wanted_named = {}
    for operator in expected:
        for group, resources in named.get(operator, {}).items():
            wanted_named.setdefault(group, set()).update(resources)
    found_named = {}

    rules = roles[0].get("rules") or []
    found_rules = {}
    for rule in rules:
        verbs = sorted(rule.get("verbs") or [])
        if "resourceNames" in rule:
            if verbs != THE_NAMED_PROBE_VERBS:
                failures.append(
                    f"expected exactly {THE_NAMED_PROBE_VERBS} on the {job_name} rule "
                    f"naming {rule.get('resourceNames')}, found {verbs}. The probe "
                    f"deletes an object it never creates, and reads it until it is gone"
                )
            if rule.get("resourceNames") != [named_resource]:
                failures.append(
                    f"expected the {job_name} named rule to name exactly "
                    f"[{named_resource!r}], found {rule.get('resourceNames')}"
                )
            for group in rule.get("apiGroups") or []:
                found_named.setdefault(group, set()).update(rule.get("resources") or [])
            continue
        dry_run_rule = bool(rule.get("apiGroups")) and set(rule["apiGroups"]) <= DRY_RUN_GROUPS
        if dry_run_rule and verbs != THE_DRY_RUN_VERBS:
            failures.append(
                f"expected exactly {THE_DRY_RUN_VERBS} on the {job_name} rule for "
                f"{rule.get('resources')}, found {verbs}. The probe only dry-runs "
                f"this kind, so it needs `create` and nothing else"
            )
        elif not dry_run_rule and verbs != unnamed_verbs:
            failures.append(
                f"expected {len(unnamed_verbs)} verbs on every unnamed {job_name} rule, "
                f"exactly {unnamed_verbs}, found {len(verbs)}: {verbs}. The probe "
                f"creates an object, reads it and deletes it; `list` would let it "
                f"enumerate every object of that kind in the namespace and it needs none"
            )
        for group in rule.get("apiGroups") or []:
            found_rules.setdefault(group, set()).update(rule.get("resources") or [])

    if found_rules != wanted_rules:
        failures.append(
            f"expected the {job_name} Role scoped to {ded(wanted_rules)}, found "
            f"{ded(found_rules)}. The rules follow the probes this render enables, so "
            f"a rule left behind grants a permission no probe uses"
        )
    if found_named != wanted_named:
        failures.append(
            f"expected the {job_name} Role's named rules scoped to {ded(wanted_named)}, "
            f"found {ded(found_named)}"
        )
    return failures


def ded(rules: dict[str, set[str]]) -> dict[str, list[str]]:
    return {group: sorted(resources) for group, resources in sorted(rules.items())}


def test_the_preflight_role_carries_create_get_delete_and_never_list():
    failures = rbac_failures(adopter_render(), EXPECTED_OPERATORS_AT_R2)
    assert failures == [], "\n".join(failures)


def test_the_preflight_role_follows_the_probes_the_render_enables(tmp_path):
    """R3 with `probes.keda` and `probes.mariadb` true: three probes, four rules."""
    values = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    failures = rbac_failures(
        adopter_render(CHART, "-f", str(values)), EXPECTED_OPERATORS_AT_R3_BOTH
    )
    assert failures == [], "\n".join(failures)


def test_the_preflight_role_carries_the_cnpg_rule_only_where_its_probe_is_on(tmp_path):
    """R3 with `probes.cnpg` true: cert-manager and CloudNativePG, and nothing else.

    `create` on `clusters.postgresql.cnpg.io` is the one verb the dry run exercises
    and the only one the Role grants (yaadgaar 1179).
    """
    values = overrides(tmp_path / "cnpg-on.yaml", "preflight:\n  probes:\n    cnpg: true\n")
    failures = rbac_failures(
        adopter_render(CHART, "-f", str(values)), ["cert-manager", "cloudnative-pg"]
    )
    assert failures == [], "\n".join(failures)


def test_the_dry_run_kinds_carry_create_and_nothing_else(tmp_path):
    """R3 with `probes.mariadb` and `probes.cnpg` true (yaadgaar 1179).

    The mariadb and CloudNativePG probes send ONE server-side dry-run POST
    (`?dryRun=All`) and persist nothing. `create` is the only verb they use, so the
    Role grants `create` on those two kinds and no `get` and no `delete`.
    """
    values = overrides(
        tmp_path / "dry-run-on.yaml",
        "preflight:\n  probes:\n    mariadb: true\n    cnpg: true\n",
    )
    documents = adopter_render(CHART, "-f", str(values))
    roles = of_kind(preflight_objects(documents), "Role")
    assert len(roles) == 1, roles
    granted = {}
    for rule in roles[0].get("rules") or []:
        for group in rule.get("apiGroups") or []:
            for resource in rule.get("resources") or []:
                granted.setdefault((group, resource), []).extend(rule.get("verbs") or [])
    for kind in DRY_RUN_KINDS:
        assert sorted(granted.get(kind, [])) == ["create"], (kind, granted.get(kind))
    failures = rbac_failures(documents, ["cert-manager", "mariadb-operator", "cloudnative-pg"])
    assert failures == [], "\n".join(failures)


def test_the_dry_run_probes_never_read_or_delete_what_they_post():
    """The probe script sends no GET or DELETE on the dry-run kinds."""
    script = preflight_script(adopter_render(CHART, "--set", "preflight.probes.mariadb=true", "--set", "preflight.probes.cnpg=true"))
    for kind in ("mariadbs", "clusters"):
        assert f"{kind}?dryRun=All" in script
    assert 'request DELETE "$mariadbs' not in script
    assert 'request DELETE "$clusters' not in script
    assert 'request GET "$mariadbs' not in script
    assert 'request GET "$clusters' not in script


def chart_with_list_on_the_preflight_role(destination: Path) -> Path:
    """The verb gate's red case: `list` added back."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    rbac = copy / "templates" / "preflight-rbac.yaml"
    text = rbac.read_text()
    line = '    verbs: ["create", "get", "delete"]'
    assert line in text, "the verb list moved; this red case is now testing nothing"
    rbac.write_text(text.replace(line, '    verbs: ["create", "get", "delete", "list"]'))
    return copy


def test_a_fourth_verb_reddens_the_preflight_rbac_gate(tmp_path):
    failures = rbac_failures(
        adopter_render(chart_with_list_on_the_preflight_role(tmp_path)),
        EXPECTED_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "`list` was added to the preflight Role and the verb gate passed"
    assert "exactly ['create', 'delete', 'get']" in message, message


def chart_with_the_preflight_bound_to_cluster_admin(destination: Path) -> Path:
    """The wiring gate's red case, and it renders NO extra object at all.

    `cluster-admin` is a BUILT-IN ClusterRole, so pointing `roleRef` at it adds
    nothing to the render. An object census stays exactly where it was while the
    preflight identity becomes cluster-admin, which is why the gate compares the
    references between the rendered objects rather than counting them.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    rbac = copy / "templates" / "preflight-rbac.yaml"
    text = rbac.read_text()
    block = '  kind: Role\n  {{- dict "name" $preflight.serviceAccountName | toYaml | nindent 2 }}'
    assert block in text, "the roleRef moved; this red case is now testing nothing"
    rbac.write_text(text.replace(block, "  kind: ClusterRole\n  name: cluster-admin", 1))
    return copy


def test_binding_the_preflight_to_cluster_admin_reddens_the_wiring_gate(tmp_path):
    documents = adopter_render(chart_with_the_preflight_bound_to_cluster_admin(tmp_path))
    census = of_kind(preflight_objects(documents), "ClusterRole")
    assert census == [], (
        "binding to the built-in `cluster-admin` rendered a ClusterRole object, so "
        "this red case no longer demonstrates what it was written for"
    )
    failures = rbac_failures(documents, EXPECTED_OPERATORS_AT_R2)
    message = "\n".join(failures)
    assert failures, "the preflight was bound to cluster-admin and the wiring gate passed"
    assert "'kind': 'Role'" in message, message


# ── THE MARIADB PROBE'S TWO MESSAGE READINGS ─────────────────────────────────


def mariadb_failures(script: str) -> list[str]:
    """The mariadb probe requires the MESSAGE, and refuses the API server's own. PURE.

    A REJECTION CANNOT DISCRIMINATE. With the operator at zero replicas and
    `failurePolicy: Fail`, the API SERVER also rejects the request, because it
    cannot reach the webhook. Both the healthy and the dead cluster answer with a
    non-2xx, so a probe that requires "a rejection" reads green in both.

    SO THERE ARE TWO ASSERTIONS AND THE SECOND IS EXPLICIT. The rejection must carry
    the OPERATOR-AUTHORED text, and a rejection whose message is the API server's
    `failed calling webhook … connection refused` is a FAILURE BY NAME rather than
    by falling out of the first assertion — which would report the operator's
    absence as "the message did not match" and name nothing.
    """
    failures = []
    measured = yaml.safe_load((CHART / "values.yaml").read_text())["preflight"]["mariadb"]

    for reading, why in (
        (
            MARIADB_DENIED_BY,
            "the webhook's own refusal, which is what proves the operator's "
            "admission path is live",
        ),
        (
            MARIADB_VALIDATION,
            "the operator's own validation text, which is what tells its refusal "
            "apart from CRD schema validation",
        ),
        (
            MARIADB_UNREACHABLE,
            "the API server's unreachable-webhook message, refused BY NAME",
        ),
    ):
        string = measured[reading]
        # READ OUT OF `values.yaml` AND LOOKED FOR IN THE RENDER, so the gate
        # follows the value rather than a copy of it. A string edited in
        # `values.yaml` and not reaching the script is exactly the drift the
        # measurement was recorded to catch.
        if string not in script:
            failures.append(
                f"the mariadb probe does not carry `preflight.mariadb.{reading}` "
                f"({string!r}) — {why}"
            )

    # AND THE UNREACHABLE READING IS A REFUSAL, NOT ONE MORE THING THE MESSAGE
    # MUST CONTAIN. Falling out of the other two would report a dead operator as
    # "the message did not match", which names a string comparison where the
    # answer is "mariadb-operator is not running".
    use = '"$MARIADB_UNREACHABLE"'
    if measured[MARIADB_UNREACHABLE] in script and use in script:
        window = script[script.index(use) : script.index(use) + 500]
        if "CONTROLLER is not running" not in window:
            failures.append(
                f"the mariadb probe carries `preflight.mariadb.{MARIADB_UNREACHABLE}` "
                f"but does not refuse on it by name: nothing within its block says "
                f"the controller is not running, so an absent operator is reported "
                f"as a failed string match"
            )
    return failures


def test_the_mariadb_probe_requires_the_operators_message_and_refuses_the_api_servers(tmp_path):
    """R3 with `probes.mariadb` true: the probe only renders where its key is true."""
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(adopter_render(CHART, "-f", str(values)))
    failures = mariadb_failures(script)
    assert failures == [], "\n".join(failures)


def chart_without_the_unreachable_webhook_arm(destination: Path) -> Path:
    """The second assertion's red case: the API-server refusal deleted."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    marker = "MARIADB_UNREACHABLE="
    assert marker in text, "the unreachable reading moved; this red case is now testing nothing"
    job.write_text(re.sub(r"^.*MARIADB_UNREACHABLE.*$\n?", "", text, flags=re.MULTILINE))
    return copy


def test_dropping_the_unreachable_webhook_refusal_reddens_the_mariadb_gate(tmp_path):
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(
        adopter_render(chart_without_the_unreachable_webhook_arm(tmp_path), "-f", str(values))
    )
    failures = mariadb_failures(script)
    message = "\n".join(failures)
    assert failures, (
        "the API-server unreachable-webhook refusal was deleted and the mariadb gate "
        "passed, so a dead operator would read as a green probe"
    )
    assert MARIADB_UNREACHABLE in message, message


def chart_whose_unreachable_arm_names_no_operator(destination: Path) -> Path:
    """The SECOND assertion's own red case: the check kept, the naming removed.

    Deleting the reading altogether (above) is the coarse mutation. This is the
    fine one, and it is the failure the plan names explicitly: the probe still
    notices that the API server could not reach the webhook, and reports it as a
    string that did not match. An operator reading that message learns nothing
    about mariadb-operator being absent, which is the whole answer.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    line = "preflight: mariadb-operator configures a webhook on this kind, so its CONTROLLER is not running; the body below names the webhook that was unreachable."
    assert line in text, "the unreachable refusal's wording moved; this red case is now testing nothing"
    job.write_text(text.replace(line, "preflight: the message did not match.", 1))
    return copy


def test_an_unreachable_arm_that_names_no_operator_reddens_the_mariadb_gate(tmp_path):
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(
        adopter_render(chart_whose_unreachable_arm_names_no_operator(tmp_path), "-f", str(values))
    )
    failures = mariadb_failures(script)
    message = "\n".join(failures)
    assert failures, (
        "the unreachable-webhook arm stopped naming the operator and the mariadb "
        "gate passed, so an absent mariadb-operator would be reported as a failed "
        "string comparison"
    )
    assert "does not refuse on it by name" in message, message


# ── CAN EACH MARIADB STRING MATCH A REAL BODY, AND IN WHAT ORDER ARE THEY READ ─


def mariadb_needle(script: str, reading: str) -> str:
    """The value `grep -qF` is handed for `reading` at run time. PURE.

    READ OUT OF THE RENDER, NOT OUT OF `values.yaml`, and that is the whole point
    of this helper. `mariadb_failures` above asks whether the value REACHES the
    script; these gates ask what the script then DOES with it, so they have to read
    the needle after `squote` and after the template rather than the key it came
    from. It also removes the trap the red cases below would otherwise walk into: a
    helper reading `CHART` while the case renders a mutated copy reads the shipped
    value, passes, and asserts nothing.
    """
    variable = MARIADB_SHELL_VARIABLE[reading]
    match = re.search(r"^\s*" + variable + r"='(?P<needle>[^']*)'\s*$", script, re.MULTILINE)
    assert match, (
        f"the rendered script assigns no {variable}, so this gate has no needle to "
        f"check and would pass having examined nothing"
    )
    return match.group("needle")


def api_server_body(message: str) -> str:
    """The bytes `curl` writes to `$body` when the API server refuses with `message`. PURE.

    NOT A STRING THIS SUITE CHOSE. A refused admission is answered with a
    `metav1.Status`, and `message` is one JSON STRING FIELD of it — so what the
    probe greps is the JSON ENCODING of the message and never the message.
    `json.dumps` applies exactly that encoding, which is the one step the whole gate
    turns on: a `"` in the message becomes `\\"` in the body.
    """
    return json.dumps(
        {
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": message,
            "reason": "BadRequest",
            "code": 400,
        },
        separators=(",", ":"),
    )


def mariadb_escaping_failures(script: str) -> list[str]:
    """Whether each mariadb needle CAN MATCH the body it is greped against. PURE.

    THE GAP THIS CLOSES SHIPPED A REAL DEFECT ON THIS BRANCH. `mariadb_failures`
    asserts a string REACHES the script; nothing asserted it could match a body.
    `deniedBy` carried `admission webhook "vmariadb-v1alpha1.kb.io" denied the
    request`, which is how `kubectl` prints the message and not what is on the
    wire: the API server builds that prefix with `%q` into
    `metav1.Status.Message`, a JSON string, so the quotes arrive as `\\"` and
    `grep -F` for a literal `"` matches nothing. The probe therefore MISSED ON A
    HEALTHY CLUSTER — the Job exits 1, `backoffLimit: 0` forbids the retry, and
    the `pre-install` hook aborts the install naming a string comparison.

    So the check is the probe's own operation, run in Python: `grep -qF "$X"
    "$body"` is a fixed-string search for the needle in the body's bytes, which is
    `in`. The red case is a needle carrying an unescaped `"`.
    """
    failures = []
    for reading in MARIADB_ARM_ORDER:
        needle = mariadb_needle(script, reading)
        body = api_server_body(MARIADB_MESSAGE_FOR[reading])
        if needle not in body:
            failures.append(
                f"`preflight.mariadb.{reading}` reaches the script as {needle!r} and "
                f"cannot match one byte of the body the API server writes for it, "
                f"{body}. `grep -qF` searches the RAW response, where a `\"` in the "
                f"message is `\\\"`, so a needle carrying a literal `\"` misses on a "
                f"HEALTHY cluster and aborts the install naming a string comparison"
            )
    return failures


def test_every_mariadb_string_can_match_an_api_server_body(tmp_path):
    """R3 with `probes.mariadb` true: the three needles, against real response bodies."""
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(adopter_render(CHART, "-f", str(values)))
    failures = mariadb_escaping_failures(script)
    assert failures == [], "\n".join(failures)


def chart_with_the_webhooks_name_back_in_denied_by(destination: Path) -> Path:
    """The escaping gate's red case: the value this branch shipped, restored.

    NOT AN INVENTED MUTATION. This is the exact string the branch carried and the
    exact defect it caused, so the case is at once the permanent red case and the
    demonstration against the real bug.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    values = copy / "values.yaml"
    text = values.read_text()
    line = "    deniedBy: denied the request\n"
    assert line in text, (
        "`preflight.mariadb.deniedBy` no longer reads `denied the request`; this red "
        "case is now testing nothing"
    )
    quoted = "    deniedBy: 'admission webhook \"vmariadb-v1alpha1.kb.io\" denied the request'\n"
    values.write_text(text.replace(line, quoted, 1))
    return copy


def test_an_unescaped_quote_in_a_mariadb_string_reddens_the_escaping_gate(tmp_path):
    """The webhook's name put back in `deniedBy`: it renders, and it can never match."""
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(
        adopter_render(chart_with_the_webhooks_name_back_in_denied_by(tmp_path), "-f", str(values))
    )
    failures = mariadb_escaping_failures(script)
    message = "\n".join(failures)
    assert failures, (
        "`deniedBy` carried an unescaped `\"` and the escaping gate passed, so a "
        "needle that cannot match a single byte of a real body would ship again"
    )
    assert MARIADB_DENIED_BY in message, message


def mariadb_arm_position(script: str, reading: str) -> int:
    """Where `reading`'s arm stands in the rendered script. PURE."""
    variable = MARIADB_SHELL_VARIABLE[reading]
    match = re.search(r'grep -qF "\$' + variable + r'" "\$body"', script)
    assert match, (
        f"the rendered script greps no {variable}, so there is no arm to place and "
        f"this gate would pass having examined nothing"
    )
    return match.start()


def mariadb_order_failures(script: str) -> list[str]:
    """Whether the three arms are read in the order the chart documents. PURE.

    THE ORDER IS LOAD-BEARING AND WAS ASSERTED BY NOTHING. The reviewer moved the
    unreachable block BELOW the `deniedBy` block: 65 passed and `sh -n` was clean,
    because `mariadb_failures` searches 500 characters after the FIRST use of
    `"$MARIADB_UNREACHABLE"` and that window travels with the block.

    Against an unreachable-webhook body the documented order answers "the API
    server could not reach the admission webhook … its CONTROLLER is not running".
    The swapped order answers "the rejection did not come from mariadb-operator's
    admission webhook" — a string comparison standing where the operator's absence
    belongs, which is the plan's own red case landing silently.

    AND THE ORDER IS WHAT MAKES `denied the request` SAFE, not only what makes the
    message good. Now that the needle no longer carries the webhook's name it would
    also match another webhook's refusal; it never meets one, because the
    unreachable reading is read first and the validation reading follows.
    """
    failures = []
    placed = [(reading, mariadb_arm_position(script, reading)) for reading in MARIADB_ARM_ORDER]
    for (earlier, first), (later, second) in zip(placed, placed[1:]):
        if first >= second:
            failures.append(
                f"the mariadb probe reads `preflight.mariadb.{later}` at character "
                f"{second} and `preflight.mariadb.{earlier}` at {first}, so {earlier} "
                f"is no longer read first. The order is what decides which failure a "
                f"body is reported AS, and every arm below one of these presumes the "
                f"arm above it did not fire"
            )
    return failures


def test_the_mariadb_arms_read_the_unreachable_webhook_first(tmp_path):
    """R3 with `probes.mariadb` true: unreachable, then the refusal, then the validation."""
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(adopter_render(CHART, "-f", str(values)))
    failures = mariadb_order_failures(script)
    assert failures == [], "\n".join(failures)


def arm_block(text: str, variable: str) -> str:
    """One `if … grep -qF "$VARIABLE" … fi` arm, whole, out of the template."""
    match = re.search(
        r"^[ ]*if (?:! )?grep -qF \"\$" + variable + r"\" \"\$body\"; then\n.*?^[ ]*fi\n",
        text,
        re.DOTALL | re.MULTILINE,
    )
    assert match, (
        f"the {variable} arm is no longer an `if grep -qF` block; this red case is "
        f"now testing nothing"
    )
    return match.group(0)


def chart_with_the_mariadb_arms_swapped(destination: Path) -> Path:
    """The ordering gate's red case: the unreachable arm moved BELOW the refusal.

    The reviewer's own mutation, committed as a case. It leaves the script valid —
    `sh -n` is clean and every other gate here stays green — and changes only which
    failure an unreachable-webhook body is reported as.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    unreachable = arm_block(text, "MARIADB_UNREACHABLE")
    denied = arm_block(text, "MARIADB_DENIED_BY")
    assert text.index(unreachable) < text.index(denied), (
        "the unreachable arm already stands below the refusal in the template, so "
        "this red case would restore the documented order rather than break it"
    )
    placeholder = "@@SWAP@@\n"
    assert placeholder not in text
    swapped = text.replace(unreachable, placeholder, 1)
    swapped = swapped.replace(denied, unreachable, 1)
    swapped = swapped.replace(placeholder, denied, 1)
    job.write_text(swapped)
    return copy


def test_swapping_the_mariadb_arms_reddens_the_ordering_gate(tmp_path):
    values = overrides(tmp_path / "mariadb-on.yaml", "preflight:\n  probes:\n    mariadb: true\n")
    script = preflight_script(
        adopter_render(chart_with_the_mariadb_arms_swapped(tmp_path), "-f", str(values))
    )
    failures = mariadb_order_failures(script)
    message = "\n".join(failures)
    assert failures, (
        "the unreachable-webhook arm was moved below the refusal and the ordering "
        "gate passed, so an absent mariadb-operator would again be reported as a "
        "rejection that came from the wrong place"
    )
    assert MARIADB_UNREACHABLE in message, message


# ── THE SCRIPT'S OWN SHAPE ───────────────────────────────────────────────────


def test_no_request_body_generates_anything_inside_itself(tmp_path):
    """THE TRAP THIS CHART HAS ALREADY MET ONCE, asserted rather than commented.

    A generator called as `$(...)` INSIDE A HEREDOC cannot fail the run. Command
    substitution DISCARDS the exit status, so `set -e` never sees it, and a pipeline
    reports only its LAST element's status. Every value a request body carries is
    therefore assigned to a variable and validated at the TOP LEVEL first.
    """
    values = overrides(
        tmp_path / "every-probe.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    script = preflight_script(adopter_render(CHART, "-f", str(values)))
    bodies = [match.group("body") for match in HEREDOC.finditer(script)]
    # THE COUNT IS ASSERTED, because a gate that finds no body to examine reports
    # a pass having proved nothing — and this gate would do exactly that if the
    # bodies stopped being heredocs. Four: two for cert-manager, one Deployment
    # and one ScaledObject for KEDA, one for mariadb.
    assert len(bodies) == EXPECTED_REQUEST_BODIES, (
        f"expected {EXPECTED_REQUEST_BODIES} request bodies with every probe "
        f"enabled, found {len(bodies)}. A gate examining none of them passes "
        f"whatever the script does"
    )
    offenders = [body.strip() for body in bodies if "$(" in body]
    assert offenders == [], (
        f"{len(offenders)} request bodies generate inside themselves: {offenders}. "
        f"Command substitution discards the exit status, so a generator that fails "
        f"there posts an empty value and the Job reports success"
    )


def test_the_preflight_image_is_pinned_by_digest():
    """A tag is a MOVING pointer: the same string resolves to different bytes over time.

    THE COUNT IS ASSERTED BEFORE THE PATTERN IS. A loop over `containers` examines
    whatever it is handed, so a Job rendering none of them — or a second container
    added beside the first — would walk through this green having checked nothing
    or having checked only half. One container, one image, and the pattern on it.
    """
    job = preflight_job(adopter_render())
    assert job is not None
    containers = (((job.get("spec") or {}).get("template") or {}).get("spec") or {})[
        "containers"
    ]
    assert len(containers) == EXPECTED_PREFLIGHT_CONTAINERS, (
        f"expected {EXPECTED_PREFLIGHT_CONTAINERS} container on the preflight Job, "
        f"found {len(containers)}: "
        f"{[container.get('name') for container in containers]}"
    )
    for container in containers:
        assert DIGEST_PINNED.match(container["image"]), (
            f"the preflight image {container['image']!r} is not pinned by digest"
        )


def chart_with_the_preflight_image_pinned_by_tag(destination: Path) -> Path:
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    values = copy / "values.yaml"
    text = values.read_text()
    line = [
        candidate
        for candidate in text.splitlines()
        if candidate.strip().startswith("image: curlimages/curl@sha256:")
    ]
    assert len(line) == 2, f"expected the two pinned images, found {len(line)}"
    values.write_text(text.replace(line[-1], "  image: curlimages/curl:8.16.0"))
    return copy


def test_pinning_the_preflight_image_by_tag_reddens_the_digest_gate(tmp_path):
    job = preflight_job(adopter_render(chart_with_the_preflight_image_pinned_by_tag(tmp_path)))
    assert job is not None
    containers = (((job.get("spec") or {}).get("template") or {}).get("spec") or {})[
        "containers"
    ]
    assert not any(DIGEST_PINNED.match(container["image"]) for container in containers), (
        "the preflight image was pinned by tag and the digest gate passed"
    )


def test_the_preflight_and_its_triple_are_hooks_at_ordered_weights():
    """The Job is a `pre-install` hook and its triple sits BELOW it.

    Helm applies plain resources AFTER the pre-install hooks have run, so a
    ServiceAccount rendered as an ordinary object DOES NOT EXIST when a
    `pre-install` Job tries to use it — the Job is admitted against an identity that
    is not there and the preflight fails on a healthy cluster for a reason that has
    nothing to do with any operator.

    AND THE PREFLIGHT RUNS BEFORE THE BOOTSTRAP JOBS, because the whole point of it
    is to refuse before anything else acts.
    """
    documents = adopter_render()
    mine = preflight_objects(documents)
    assert mine, "the adopter render carries no preflight objects at all"

    weights = {}
    for document in mine:
        annotations = annotations_of(document)
        assert annotations.get("helm.sh/hook") == PRE_INSTALL, (
            f"{name_of(document)} ({document.get('kind')}) is a hook in phase "
            f"{annotations.get('helm.sh/hook')!r}; the preflight is {PRE_INSTALL}"
        )
        assert annotations.get("helm.sh/hook-delete-policy") == "before-hook-creation", (
            f"{name_of(document)} does not carry `hook-delete-policy: "
            f"before-hook-creation`, so its second install meets an immutable object"
        )
        weight = annotations.get("helm.sh/hook-weight")
        assert isinstance(weight, str), (
            f"{name_of(document)} renders a hook-weight of type "
            f"{type(weight).__name__}, not str. Annotations are map[string]string, so "
            f"an unquoted integer does not decode — and the failure arrives at apply time"
        )
        weights[(document.get("kind"), name_of(document))] = int(weight)

    job_weight = weights[("Job", PREFLIGHT_JOB)]
    triple = {
        weight
        for (kind, _), weight in weights.items()
        if kind in {"ServiceAccount", "Role", "RoleBinding"}
    }
    assert triple and max(triple) < job_weight, (
        f"the preflight triple's weights {sorted(triple)} do not all sit BELOW the "
        f"Job's {job_weight}, so the Job can be admitted before its identity exists"
    )

    # SCOPED TO THE PRE-INSTALL JOBS, and that is not tidiness. A `hook-weight`
    # orders hooks WITHIN one phase and means nothing across two, so the
    # post-install probe's weight compared here would be an ordering claim about two
    # Jobs that can never run in the same phase — and it would raise `KeyError`
    # rather than fail readably for any hook Job that carried no weight at all.
    bootstrap = [
        int(annotations_of(job)["helm.sh/hook-weight"])
        for job in of_kind(documents, "Job")
        if name_of(job) != PREFLIGHT_JOB
        and annotations_of(job).get("helm.sh/hook") == PRE_INSTALL
    ]
    assert bootstrap and job_weight < min(bootstrap), (
        f"the preflight Job's weight {job_weight} does not sit below the bootstrap "
        f"Jobs' {sorted(bootstrap)}; the preflight exists to refuse before anything "
        f"else acts"
    )


# ── THE POST-INSTALL ENVOY GATEWAY PROBE ─────────────────────────────────────
# WHAT THIS SECTION CANNOT PROVE, said once and not repeated per case. Every
# assertion here is taken over `helm template` output. That the probe actually goes
# RED against a cluster whose Envoy Gateway controller is scaled to zero is a
# RUN-TIME verdict, and the plan this chart is built from defers it to the
# bare-install proof — as it does the assertion that no Gateway of the probe's name
# survives a failing case. Nothing here may be reported as proving either.
#
# WHAT IT DOES PROVE is everything the scaled-to-zero verdict RESTS ON, each of
# which is a render-time property with a mutation that breaks it: that the probe
# waits for `Programmed` and not for `Accepted`, that it deletes any object of its
# fixed name and waits for it to be GONE before creating its own — so the status it
# reads can only have been written by this run — and that it deletes what it made on
# every exit path. A probe missing any one of those reads green with the controller
# at zero.

# The `await` call the probe makes, read off the RENDERED script: which condition it
# waits for, which status it accepts, which MESSAGE it requires alongside them, and
# which operator it names when it gives up.
AWAIT_CALL = re.compile(
    r'^\s*await\s+"(?P<path>[^"]+)"\s+(?P<condition>\w+)\s+(?P<status>\S+)\s+'
    r'"(?P<message>[^"]*)"\s+"(?P<operator>[^"]+)"\s*$',
    re.MULTILINE,
)

# The condition the probe must take, and the weaker one it must never take.
THE_PROGRAMMED_CONDITION = "Programmed"
THE_WEAKER_CONDITION = "Accepted"

# The matcher itself, and the needle the probe hands it. Both read off the RENDERED
# script, because the gate below RUNS them rather than reading them.
CONDITION_MATCHER = re.compile(
    r"^(?P<indent>[ ]*)condition_matches\(\) \{\n(?:.*\n)*?(?P=indent)\}$",
    re.MULTILINE,
)
PROGRAMMED_MESSAGE_ASSIGNMENT = re.compile(r"^[ ]*PROGRAMMED_MESSAGE=.*$", re.MULTILINE)

# `trap cleanup EXIT` at the TOP LEVEL. Inside a function it is scoped to that
# function's shell and never fires for the Job.
CLEANUP_TRAP = re.compile(r"^\s*trap cleanup EXIT\s*$", re.MULTILINE)

# The `create()` wrapper's body, to read whether it removes before it creates.
CREATE_FUNCTION = re.compile(r"^\s*create\(\) \{\n(?P<body>(?:.*\n)*?)\s*\}\s*$", re.MULTILINE)

# Two request bodies: the probe's own EnvoyProxy and the probe Gateway. Asserted so
# the body gates below cannot pass by examining none.
EXPECTED_PROBE_REQUEST_BODIES = 2


def probe_request_bodies(script: str) -> list[dict]:
    """Every body the probe POSTs, parsed. PURE.

    PARSED RATHER THAN GREPED, because the claims here are structural — which class,
    which EnvoyProxy, which listener protocol — and a regex over the rendered text
    would pass on a body that is no longer valid JSON at all.
    """
    return [json.loads(match.group("body")) for match in HEREDOC.finditer(script)]


def probe_body_of_kind(script: str, kind: str) -> dict | None:
    """The one body of `kind` the probe POSTs, or None when it POSTs none. PURE.

    SELECTED BY KIND, NEVER BY POSITION. The first body used to be the Gateway
    because it was the only one; a gate reading `bodies[0]` would silently read the
    EnvoyProxy the day the order moved.
    """
    found = [body for body in probe_request_bodies(script) if body.get("kind") == kind]
    assert len(found) <= 1, f"the probe POSTs {len(found)} {kind} bodies; expected at most 1"
    return found[0] if found else None


def probe_gateway_body(script: str) -> dict:
    """The Gateway the probe POSTs, parsed. PURE."""
    bodies = probe_request_bodies(script)
    assert len(bodies) == EXPECTED_PROBE_REQUEST_BODIES, (
        f"expected {EXPECTED_PROBE_REQUEST_BODIES} request bodies in the probe script, "
        f"found {len(bodies)}. A gate examining none of them passes whatever the "
        f"script does"
    )
    body = probe_body_of_kind(script, "Gateway")
    assert body is not None, "the probe POSTs no Gateway, so there is nothing to probe with"
    return body


def test_the_two_probe_jobs_own_disjoint_object_sets():
    """THE SEPARATION IS ASSERTED, NOT LEFT TO WHAT THE OBJECTS HAPPEN TO BE CALLED.

    Half the gates in this file say "the preflight's objects" and assert exactly one
    ServiceAccount, one Role and one RoleBinding among them. If the post-install
    probe's triple were ever swept into that set, every one of them would redden for
    a reason none of their messages would name — so the two sets are read at R2,
    required to be non-empty, and required to share nothing.
    """
    documents = adopter_render()
    pre = {(document.get("kind"), name_of(document)) for document in preflight_objects(documents)}
    post = {
        (document.get("kind"), name_of(document))
        for document in post_install_probe_objects(documents)
    }
    assert pre, "R2 carries no pre-install preflight objects, so this gate compares nothing"
    assert post, "R2 carries no post-install probe objects, so this gate compares nothing"
    assert pre & post == set(), (
        f"the two probe Jobs' object sets overlap on {sorted(pre & post)}. Every gate "
        f"in this file that says `the preflight` would then silently mean both"
    )
    assert len(post) == EXPECTED_POST_INSTALL_PROBE_OBJECTS_AT_R2, (
        f"expected {EXPECTED_POST_INSTALL_PROBE_OBJECTS_AT_R2} post-install probe "
        f"objects at R2 — the Job and its own triple — found {len(post)}: {sorted(post)}"
    )


def test_the_defaults_render_no_post_install_probe_object_at_all():
    """R1: `gatewayListener.create` is false, so the probe resolves false and no Job."""
    rendered = post_install_probe_objects(defaults_render())
    assert rendered == [], (
        f"expected {EXPECTED_POST_INSTALL_OBJECTS_AT_R1} post-install probe objects at "
        f"the chart's defaults, found {len(rendered)}: "
        f"{sorted((document.get('kind'), name_of(document)) for document in rendered)}"
    )


def test_the_listener_toggle_true_at_the_defaults_reddens_the_post_install_zero(tmp_path):
    """R1's red case, and it is a VALUES flip: make the fourth probe resolve true.

    `--api-versions` is passed because `render-checks.yaml` refuses the moment
    `gatewayListener.create` is on — without it this case would read that refusal
    instead of the zero it is trying to redden.
    """
    values = overrides(tmp_path / "listener-on.yaml", "gatewayListener:\n  create: true\n")
    rendered = post_install_probe_objects(render(CHART, *API_VERSIONS, "-f", str(values)))
    assert rendered, (
        "`gatewayListener.create` was turned true at the defaults, its probe should "
        "have resolved true and rendered the post-install Job, and the zero passed anyway"
    )


def test_the_post_install_probe_list_equals_its_denominator_at_the_adopter_values():
    """R2 from step 5b: Envoy Gateway alone, in a Job whose denominator is its own."""
    failures = post_install_probe_set_failures(
        adopter_render(), EXPECTED_POST_INSTALL_OPERATORS_AT_R2
    )
    assert failures == [], "\n".join(failures)
    assert len(EXPECTED_POST_INSTALL_OPERATORS_AT_R2) == EXPECTED_POST_INSTALL_PROBES_AT_R2


def chart_with_a_second_gateway_in_the_probe(destination: Path) -> Path:
    """The register row's red case: a second Gateway in the Job that no key enables."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = 'PROBES="{{ join " " $probes }}"'
    assert line in text, "the PROBES line moved; this red case is now testing nothing"
    job.write_text(text.replace(line, 'PROBES="{{ join " " $probes }} envoy-gateway-second"', 1))
    return copy


def test_a_second_gateway_no_key_enables_reddens_the_post_install_denominator(tmp_path):
    failures = post_install_probe_set_failures(
        adopter_render(chart_with_a_second_gateway_in_the_probe(tmp_path)),
        EXPECTED_POST_INSTALL_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "a second probe nothing enables was added and the denominator passed"
    assert "holds 2 probes against a denominator of 1" in message, message


def chart_without_the_post_install_denominator_equality(destination: Path) -> Path:
    """The gate's own red case: the run-time comparison deleted from the probe script."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    equality = '[ "$declared" -eq "$EXPECTED_PROBES" ] || {'
    assert equality in text, "the equality moved; this red case is now testing nothing"
    end = text.index(equality)
    closing = text.index("}\n", end) + len("}\n")
    job.write_text(text[:end] + text[closing:])
    return copy


def test_deleting_the_post_install_run_time_equality_reddens_the_gate(tmp_path):
    failures = post_install_probe_set_failures(
        adopter_render(chart_without_the_post_install_denominator_equality(tmp_path)),
        EXPECTED_POST_INSTALL_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "the run-time equality was deleted and the post-install gate passed"
    assert "carries no top-level" in message, message


def await_call(script: str):
    match = AWAIT_CALL.search(script)
    assert match, (
        "the rendered probe script makes no `await` call, so it waits for no "
        "condition and this gate would pass having examined nothing"
    )
    return match


def condition_choice_failures(script: str) -> list[str]:
    """`Programmed`, NOT `Accepted`, AND THE DIFFERENCE IS THE WHOLE PROBE. PURE.

    `Accepted=True` means the controller validated the Gateway's spec against its
    GatewayClass; `Programmed=True` means the data plane for it exists. A controller
    that accepts and never programs is the half-dead case this probe is for.

    THE WEAKER CONDITION IS REFUSED BY NAME rather than left out of the check, so a
    silent downgrade to `Accepted` fails here instead of shipping as a probe that
    still says it proves a running data plane.

    A HELPER RATHER THAN A TEST BODY, so the red case below can CALL THIS GATE and
    assert the message it produces. A red case that only re-reads the mutation it
    applied proves the mutation landed and says nothing about whether anything would
    have caught it — which is the shape the denominator and RBAC gates in this file
    already avoid.
    """
    failures = []
    call = await_call(script)
    if call.group("condition") != THE_PROGRAMMED_CONDITION:
        failures.append(
            f"the probe waits for {call.group('condition')!r}; it must wait for "
            f"{THE_PROGRAMMED_CONDITION!r}. If that condition turns out not to be set "
            f"at the pinned Envoy Gateway version, that is a measurement that changes "
            f"this probe and is recorded with its reason — never a silent downgrade"
        )
    if call.group("status") != "True":
        failures.append(f"the probe accepts status {call.group('status')!r}: {call.group(0)}")
    if THE_WEAKER_CONDITION in script:
        failures.append(
            f"the probe script mentions {THE_WEAKER_CONDITION!r}, which a Gateway "
            f"carries with the controller at zero replicas once it has ever been "
            f"reconciled"
        )
    if "Envoy Gateway" not in call.group("operator"):
        failures.append(
            f"the probe's timeout names {call.group('operator')!r} rather than the "
            f"operator, so a failure would report a condition instead of an absent "
            f"controller"
        )
    return failures


def test_the_probe_waits_for_programmed_and_never_for_accepted():
    failures = condition_choice_failures(post_install_probe_script(adopter_render()))
    assert failures == [], "\n".join(failures)


def chart_whose_probe_waits_for_accepted(destination: Path) -> Path:
    """The condition gate's red case: the stronger condition swapped for the weaker."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = 'await "$gateways/$PROBE_NAME" Programmed True "$PROGRAMMED_MESSAGE" "Envoy Gateway"'
    assert line in text, "the await call moved; this red case is now testing nothing"
    swapped = 'await "$gateways/$PROBE_NAME" Accepted True "$PROGRAMMED_MESSAGE" "Envoy Gateway"'
    job.write_text(text.replace(line, swapped, 1))
    return copy


def test_waiting_for_accepted_reddens_the_condition_gate(tmp_path):
    """THE GATE IS CALLED, not the mutation re-read."""
    script = post_install_probe_script(
        adopter_render(chart_whose_probe_waits_for_accepted(tmp_path))
    )
    failures = condition_choice_failures(script)
    message = "\n".join(failures)
    assert failures, "the probe was changed to wait for the weaker condition and the gate passed"
    assert "the probe waits for 'Accepted'" in message, message


def freshness_failures(script: str) -> list[str]:
    """FRESHNESS IS WHAT MAKES THE SCALED-TO-ZERO CASE RED, and it is a line of shell.

    A Gateway left behind by a killed run carries a status a PREVIOUS reconcile
    wrote. Reading that back is exactly the already-persisted-condition defect the
    pre-install Envoy Gateway probe was dropped for, reappearing on the post-install
    side: with the controller at zero the probe would read a stale `Programmed=True`
    and report a pass. So the script deletes any object of its fixed name and waits
    for it to be GONE before creating its own.

    A HELPER RATHER THAN A TEST BODY, for the reason `condition_choice_failures`
    states: the red case below calls this and asserts the message. PURE.
    """
    failures = []
    match = CREATE_FUNCTION.search(script)
    assert match, "the probe script defines no `create()`, so there is nothing to place"
    body = match.group("body")
    if 'remove "$1"' not in body:
        failures.append(
            "the probe's `create()` does not remove the object of its fixed name "
            "first, so a Gateway left by a killed run is read back with the status an "
            f"earlier reconcile wrote: {body}"
        )
        return failures
    if body.index('remove "$1"') >= body.index("request POST"):
        failures.append(
            f"the probe removes AFTER it creates, which collides with the leftover "
            f"rather than replacing it: {body}"
        )
    return failures


def test_the_probe_removes_any_prior_gateway_before_creating_its_own():
    failures = freshness_failures(post_install_probe_script(adopter_render()))
    assert failures == [], "\n".join(failures)


def chart_whose_probe_does_not_remove_first(destination: Path) -> Path:
    """The freshness gate's red case: the remove-before-create deleted."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = '                remove "$1"\n'
    assert line in text, "the remove-before-create moved; this red case is now testing nothing"
    job.write_text(text.replace(line, "", 1))
    return copy


def test_dropping_the_remove_before_create_reddens_the_freshness_gate(tmp_path):
    """THE GATE IS CALLED, not the mutation re-read."""
    script = post_install_probe_script(
        adopter_render(chart_whose_probe_does_not_remove_first(tmp_path))
    )
    failures = freshness_failures(script)
    message = "\n".join(failures)
    assert failures, "the remove-before-create was deleted and the freshness gate passed"
    assert "does not remove the object of its fixed name first" in message, message


def cleanup_failures(script: str) -> list[str]:
    """`hook-delete-policy` DOES NOT DO THIS, and a Gateway is not inert. PURE.

    `before-hook-creation` deletes the JOB before the next hook run; it never touches
    objects that Job created. Envoy Gateway provisions a Deployment and a Service per
    Gateway, so a probe that times out and exits 1 would leave real proxy
    infrastructure standing. The trap runs on EXIT — success and failure alike — and
    it runs at the TOP LEVEL, because a trap set inside a function is scoped to that
    function's shell and never fires for the Job.

    A HELPER RATHER THAN A TEST BODY, for the reason `condition_choice_failures`
    states: the red case below calls this and asserts the message.
    """
    failures = []
    if not CLEANUP_TRAP.search(script):
        failures.append(
            "the probe script carries no top-level `trap cleanup EXIT`, so a probe "
            "that times out leaves its Gateway — and the proxy Deployment and Service "
            "Envoy Gateway provisioned for it — standing"
        )
    if 'request DELETE "$path" ""' not in script:
        failures.append(
            "the probe's cleanup issues no DELETE, so the trap fires and removes nothing"
        )
    # A WHOLE LINE: the `000` record (ledger 1263) carries the same assignment after
    # `&& `, and it alone records nothing on a create that succeeds.
    if not re.search(r'^[ ]*CREATED="\$1 \$CREATED"[ ]*$', script, re.MULTILINE):
        failures.append(
            "the probe does not record what it created NEWEST FIRST, so the cleanup "
            "either walks an empty list and deletes nothing, or deletes the probe's "
            "EnvoyProxy while the Gateway that references it still stands — and Envoy "
            "Gateway re-provisions that Gateway from the controller's defaults"
        )
    return failures


def test_the_probe_deletes_its_gateway_on_every_exit_path():
    failures = cleanup_failures(post_install_probe_script(adopter_render()))
    assert failures == [], "\n".join(failures)


def chart_without_the_probe_cleanup_trap(destination: Path) -> Path:
    """The cleanup assertion's own red case: the trap deleted."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = "              trap cleanup EXIT\n"
    assert line in text, "the trap moved; this red case is now testing nothing"
    job.write_text(text.replace(line, "", 1))
    return copy


def test_deleting_the_cleanup_trap_reddens_the_cleanup_gate(tmp_path):
    """THE GATE IS CALLED, not the mutation re-read."""
    script = post_install_probe_script(
        adopter_render(chart_without_the_probe_cleanup_trap(tmp_path))
    )
    failures = cleanup_failures(script)
    message = "\n".join(failures)
    assert failures, "the trap was deleted and the cleanup gate passed"
    assert "carries no top-level `trap cleanup EXIT`" in message, message


def probe_gateway_failures(documents: list[dict]) -> list[str]:
    """THE CLASS IS WHAT MAKES THIS ENVOY GATEWAY'S PROBE, not the API group. PURE.

    A Gateway is `gateway.networking.k8s.io`, a SPECIFICATION every implementation
    registers. What names the operator is the GatewayClass, whose `controllerName` is
    Envoy Gateway's own — so a probe bound to any other class proves nothing about
    Envoy Gateway, and a probe bound to a class this chart does not render proves
    nothing at all.

    AND IT NAMES THE PROBE'S OWN ENVOYPROXY, NEVER `edge` (ledger 1189). `edge` may
    pin the HTTPS nodePort, and the edge Service already holds that port, so a probe
    reusing it gets its Service refused and fails on every sync of a healthy cluster.
    The probe's EnvoyProxy is `edge`'s spec without the pin, and
    `probe_infrastructure_failures` asserts that agreement; this gate asserts only
    that the reference resolves to it.

    A HELPER RATHER THAN A TEST BODY, for the reason `condition_choice_failures`
    states: the two red cases below call this and assert the message each produces.
    """
    failures = []
    body = probe_gateway_body(post_install_probe_script(documents))

    classes = of_kind(documents, "GatewayClass")
    assert len(classes) == 1, f"expected 1 rendered GatewayClass, found {classes}"
    if body["spec"]["gatewayClassName"] != name_of(classes[0]):
        failures.append(
            f"the probe Gateway binds to class {body['spec']['gatewayClassName']!r} "
            f"and this chart renders {name_of(classes[0])!r}. A class nothing created "
            f"leaves the probe `Accepted=False` forever, with no controller ever "
            f"looking at it"
        )

    own = probe_body_of_kind(post_install_probe_script(documents), "EnvoyProxy")
    own_name = (own or {}).get("metadata", {}).get("name")
    reference = body["spec"]["infrastructure"]["parametersRef"]
    if reference != {
        "group": "gateway.envoyproxy.io",
        "kind": "EnvoyProxy",
        "name": own_name,
    }:
        failures.append(
            f"the probe Gateway's parametersRef is {reference}; it must name the "
            f"EnvoyProxy the probe itself creates, {own_name!r}, so the probe's data "
            f"plane carries none of `edge`'s pinned ports"
        )

    listeners = body["spec"]["listeners"]
    if len(listeners) != 1 or listeners[0]["protocol"] != "HTTP":
        failures.append(
            f"the probe Gateway's listeners are {listeners}; one plain HTTP listener "
            f"is what keeps the probe free of a TLS Secret, a ReferenceGrant and "
            f"cert-manager, so that a red here is Envoy Gateway and nothing else"
        )
    return failures


def test_the_probe_gateway_binds_to_the_class_and_the_infrastructure_this_chart_renders():
    failures = probe_gateway_failures(adopter_render())
    assert failures == [], "\n".join(failures)


def chart_whose_probe_binds_to_another_class(destination: Path) -> Path:
    """The class gate's red case: the probe bound to a class this chart never renders."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = '"gatewayClassName":"{{ $listener.className }}",'
    assert line in text, "the class reference moved; this red case is now testing nothing"
    job.write_text(text.replace(line, '"gatewayClassName":"istio",', 1))
    return copy


def test_a_probe_bound_to_another_class_reddens_the_class_gate(tmp_path):
    """THE GATE IS CALLED, not the mutation re-read."""
    failures = probe_gateway_failures(
        adopter_render(chart_whose_probe_binds_to_another_class(tmp_path))
    )
    message = "\n".join(failures)
    assert failures, "the probe was bound to another class and the gate passed"
    assert "binds to class 'istio'" in message, message


def chart_whose_probe_names_no_infrastructure(destination: Path) -> Path:
    """The infrastructure gate's red case: the parametersRef pointed at nothing."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    line = '"name":"$PROBE_NAME"}},'
    assert line in text, "the parametersRef moved; this red case is now testing nothing"
    job.write_text(text.replace(line, '"name":"no-such-envoyproxy"}},', 1))
    return copy


def test_a_probe_whose_infrastructure_names_nothing_reddens_the_gate(tmp_path):
    """THE GATE IS CALLED, not the mutation re-read."""
    failures = probe_gateway_failures(
        adopter_render(chart_whose_probe_names_no_infrastructure(tmp_path))
    )
    message = "\n".join(failures)
    assert failures, "the parametersRef was pointed at nothing and the gate passed"
    assert "'name': 'no-such-envoyproxy'" in message, message


# ── THE PROBE'S OWN ENVOYPROXY: EDGE'S SPEC, WITHOUT THE PINNED PORT ─────────
# MEASURED 2026-09-30 on a from-scratch kind install (parent 0.3.8, platform
# 0.1.19), ledger 1189. The probe Gateway named `edge` as its infrastructure, so
# it inherited `edge`'s StrategicMerge patch pinning the HTTPS nodePort to 30443.
# The edge Service already held that port, the API server refused the probe's
# Service ("nodePort 30443: provided port is already allocated"), the probe Gateway
# stayed `Programmed=False` with `AddressNotAssigned`, and the probe failed at its
# bound on EVERY sync of a healthy cluster.
#
# THE FIX KEEPS EVERYTHING ELSE THE PROBE INHERITED, and that half is asserted as
# hard as the pin's absence. The probe exists to ask "can a Gateway be programmed
# the way the edge is", so its data plane keeps `edge`'s replicas, its scheduling
# and its Service TYPE. In Envoy Gateway v1.9.1
# (`internal/gatewayapi/status/gateway.go`, `UpdateGatewayStatusProgrammedCondition`)
# the object's `Programmed=True` needs an address AND an available Envoy replica.
# A `ClusterIP` Service is always addressed (its cluster IPs) and so is a
# `NodePort` one (the node addresses), so on those types the probe goes red only on
# replicas. A `LoadBalancer` Service is addressed only by a load-balancer
# controller. The type is copied for THAT case: a ClusterIP probe beside a
# LoadBalancer edge would read green on a cluster with no load-balancer controller
# while the edge stalls.

# This organisation's kind edge, as `test_shared_infrastructure.py` carries it
# (ADR-0809): the values the 2026-09-30 install ran with.
NODEPORT_EDGE_VALUES = """\
gatewayListener:
  envoyProxy:
    serviceType: NodePort
    httpsNodePort: 30443
    pod:
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
"""


def nodeport_render(chart: Path, destination: Path) -> list[dict]:
    """R3 — the adopter values with this organisation's pinned-NodePort edge."""
    return adopter_render(
        chart, "-f", str(overrides(destination / "nodeport-edge.yaml", NODEPORT_EDGE_VALUES))
    )


def leaves(node, path: str = "") -> dict[str, object]:
    """Flatten a parsed object to `{dotted.path: leaf}`, so a difference names its field."""
    if isinstance(node, dict):
        flat: dict[str, object] = {}
        for key, value in node.items():
            flat.update(leaves(value, f"{path}.{key}" if path else str(key)))
        return flat or {path: {}}
    if isinstance(node, list):
        flat = {}
        for index, value in enumerate(node):
            flat.update(leaves(value, f"{path}[{index}]"))
        return flat or {path: []}
    return {path: node}


def probe_infrastructure_failures(documents: list[dict]) -> list[str]:
    """The EnvoyProxy the probe Gateway names is `edge`'s spec minus the pin. PURE.

    RESOLVED THROUGH THE REFERENCE, not assumed to be the probe's own body. The
    Gateway's `parametersRef` is followed to whichever EnvoyProxy it names — one the
    probe POSTs, or one the chart renders — and THAT object is examined. So a probe
    pointed back at `edge` is examined as `edge`, which is how this gate reads red
    on the template that shipped the defect.
    """
    failures = []
    script = post_install_probe_script(documents)
    gateway = probe_gateway_body(script) if len(probe_request_bodies(script)) == EXPECTED_PROBE_REQUEST_BODIES else probe_body_of_kind(script, "Gateway")
    assert gateway is not None, "the probe POSTs no Gateway"
    reference = gateway["spec"]["infrastructure"]["parametersRef"]["name"]

    rendered = of_kind(documents, "EnvoyProxy")
    assert len(rendered) == 1, f"expected 1 rendered EnvoyProxy (edge), found {rendered}"
    edge = rendered[0]

    posted = probe_body_of_kind(script, "EnvoyProxy")
    candidates = [
        proxy for proxy in [posted, edge] if proxy and proxy["metadata"]["name"] == reference
    ]
    if not candidates:
        return [f"the probe Gateway names EnvoyProxy {reference!r}, and neither the probe nor the chart makes one"]
    named = candidates[0]

    if named is edge:
        failures.append(
            f"the probe Gateway names {reference!r}, the edge's own EnvoyProxy. Every "
            f"Service port the edge pins, the probe's Service asks for again, and the "
            f"API server refuses it"
        )

    spec = named.get("spec") or {}
    pinned = sorted(path for path, value in leaves(spec).items() if path.endswith("nodePort"))
    if pinned:
        failures.append(
            f"the EnvoyProxy the probe runs on pins {pinned} "
            f"({[leaves(spec)[path] for path in pinned]}); the edge Service already "
            f"holds that port, so the probe's Service is refused and the probe Gateway "
            f"is never programmed"
        )
    service = (((spec.get("provider") or {}).get("kubernetes") or {}).get("envoyService")) or {}
    if "patch" in service:
        failures.append(
            "the EnvoyProxy the probe runs on carries an `envoyService.patch`; the only "
            "patch this chart writes is the nodePort pin"
        )

    wanted = json.loads(json.dumps(edge.get("spec") or {}))
    wanted.get("provider", {}).get("kubernetes", {}).get("envoyService", {}).pop("patch", None)
    theirs, ours = leaves(wanted), leaves(spec)
    differing = sorted(
        path for path in set(theirs) | set(ours) if theirs.get(path) != ours.get(path)
    )
    if differing:
        failures.append(
            f"the probe's EnvoyProxy differs from edge's (minus the pin) at "
            + ", ".join(f"{path} (edge {theirs.get(path)!r}, probe {ours.get(path)!r})" for path in differing)
            + ". The probe answers for the edge only while its data plane is placed and "
            f"exposed the same way"
        )
    return failures


def test_the_probe_runs_on_edges_envoyproxy_without_the_pinned_nodeport(tmp_path):
    """RED ON THE TEMPLATE THAT SHIPPED THE DEFECT: there the reference is `edge`."""
    failures = probe_infrastructure_failures(nodeport_render(CHART, tmp_path))
    assert failures == [], "\n".join(failures)


def test_the_probe_envoyproxy_agrees_with_edge_at_the_adopter_values():
    """`LoadBalancer`, no scheduling, no pin: the agreement holds where nothing is pinned."""
    failures = probe_infrastructure_failures(adopter_render())
    assert failures == [], "\n".join(failures)


# ── EVERY PROBE OBJECT IS DELETED, IN AN ORDER THAT CANNOT RE-PROVISION ──────
# THESE GATES RUN THE RENDERED SCRIPT rather than reading it, for the reason the
# matcher gates below give: a restatement of the shell in Python proves nothing
# about the shell that ships. Everything up to the denominator is lifted verbatim
# — the helpers and the probe functions — over a fake API server that records each
# request, answers 201 to a POST, 200 to a DELETE and 404 to a GET, so `remove`
# returns at once. `await` is replaced, because what is under test is what the probe
# creates and deletes, not how it waits; its exit status picks the path.

THE_PROBES_OWN_PREFIX_END = "# ── THE DENOMINATOR, CHECKED BEFORE ANYTHING IS PROBED"
THE_JOBS_SERVICE_ACCOUNT_LINE = 'sa="/var/run/secrets/kubernetes.io/serviceaccount"'
THE_JOBS_BODY_LINE = "body=/tmp/answer"

RECORDING_API = r"""
curl() {
  method=GET; out=''; url=''; data=''
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --request|-X) method="$2"; shift 2 ;;
      --output|-o) out="$2"; shift 2 ;;
      --data-binary|-d) data="$2"; shift 2 ;;
      --user-agent|-A|--cacert|--header|-H|--write-out|-w|--max-time|--connect-timeout) shift 2 ;;
      -*) shift ;;
      *) url="$1"; shift ;;
    esac
  done
  path="${url#https://kubernetes.default.svc}"
  path="${path%%\?*}"
  count=$(( $(cat "$SCRATCH/count") + 1 ))
  echo "$count" >"$SCRATCH/count"
  if [ "$data" = "@-" ]; then cat >"$SCRATCH/payload.$count"; fi
  printf '%s %s %s\n' "$count" "$method" "$path" >>"$RECORD"
  : >"$out"
  case "$method" in
    POST) printf '201' ;;
    DELETE) printf '200' ;;
    *) printf '404' ;;
  esac
}
sleep() { :; }
"""


def run_probe_function(script: str, function: str, scratch: Path, await_status: int):
    """Run `function` from the rendered `script` over the recording API. Returns (result, calls, payloads)."""
    assert THE_PROBES_OWN_PREFIX_END in script, "the denominator marker moved"
    assert THE_JOBS_SERVICE_ACCOUNT_LINE in script, "the service-account line moved"
    assert THE_JOBS_BODY_LINE in script, "the response-body line moved"
    prefix = script.split(THE_PROBES_OWN_PREFIX_END)[0]
    prefix = prefix.replace(THE_JOBS_SERVICE_ACCOUNT_LINE, 'sa="$SCRATCH/sa"').replace(
        THE_JOBS_BODY_LINE, 'body="$SCRATCH/answer"'
    )
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "sa").mkdir(exist_ok=True)
    (scratch / "sa" / "namespace").write_text(RELEASE_NAMESPACE)
    (scratch / "sa" / "token").write_text("a-token-the-fake-never-reads")
    (scratch / "count").write_text("0")
    record = scratch / "record"
    record.write_text("")
    harness = scratch / "harness.sh"
    harness.write_text(
        RECORDING_API + prefix + f"\nawait() {{ return {await_status}; }}\n{function}\n"
    )
    binary = shutil.which("sh")
    assert binary, "no POSIX shell is on PATH, and the probe's container runs this under `sh`"
    result = subprocess.run(
        [binary, str(harness)],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "SCRATCH": str(scratch), "RECORD": str(record)},
    )
    calls = []
    for line in record.read_text().splitlines():
        number, method, path = line.split(" ", 2)
        calls.append((int(number), method, path))
    payloads = {
        int(path.name.split(".")[1]): json.loads(path.read_text())
        for path in scratch.glob("payload.*")
    }
    return result, calls, payloads


def after_the_last_post(calls: list[tuple[int, str, str]]) -> list[tuple[str, str]]:
    """The requests the probe made once it had created everything: the cleanup."""
    posts = [index for index, (_, method, _) in enumerate(calls) if method == "POST"]
    assert posts, f"the probe created nothing, so there is no cleanup to read: {calls}"
    return [(method, path) for _, method, path in calls[posts[-1] + 1 :]]


PROBE_GATEWAY_PATH = f"/apis/gateway.networking.k8s.io/v1/namespaces/{RELEASE_NAMESPACE}/gateways/envoy-gateway-probe"
PROBE_ENVOYPROXY_PATH = (
    f"/apis/gateway.envoyproxy.io/v1alpha1/namespaces/{RELEASE_NAMESPACE}/envoyproxies/envoy-gateway-probe"
)


def envoy_probe_cleanup_failures(script: str, scratch: Path) -> list[str]:
    """Both exit paths: the Gateway is deleted, then its EnvoyProxy, and both are made first."""
    failures = []
    for label, status in (("success", 0), ("failure", 1)):
        result, calls, payloads = run_probe_function(
            script, "probe_envoy_gateway", scratch / label, status
        )
        if (result.returncode == 0) != (status == 0):
            failures.append(f"{label}: the harness exited {result.returncode}; {result.stderr}")
        # WHAT THE SHELL ACTUALLY SENT, after the heredoc expanded: the Gateway must
        # name the EnvoyProxy this run POSTed, by the name the POST carried.
        sent = {body.get("kind"): body for body in payloads.values()}
        if "Gateway" in sent and "EnvoyProxy" in sent:
            named = sent["Gateway"]["spec"]["infrastructure"]["parametersRef"]["name"]
            if named != sent["EnvoyProxy"]["metadata"]["name"]:
                failures.append(
                    f"{label}: the Gateway sent names EnvoyProxy {named!r} and the "
                    f"EnvoyProxy sent is {sent['EnvoyProxy']['metadata']['name']!r}"
                )
        posted = [path for _, method, path in calls if method == "POST"]
        if not any(path.endswith("/envoyproxies") for path in posted):
            failures.append(
                f"{label}: the probe creates no EnvoyProxy of its own (POSTs {posted}), "
                f"so its Gateway runs on one it does not own"
            )
            continue
        # THE PRE-CLEAN, IN THE SAME ORDER AS THE CLEANUP: a Gateway a killed Job
        # left behind goes before the EnvoyProxy it names is replaced, or Envoy
        # Gateway re-provisions it from the controller's defaults in between.
        first_post = next(i for i, (_, m, _) in enumerate(calls) if m == "POST")
        before = [path for _, method, path in calls[:first_post] if method == "DELETE"]
        if before[:2] != [PROBE_GATEWAY_PATH, PROBE_ENVOYPROXY_PATH]:
            failures.append(
                f"{label}: before creating anything the probe deleted {before}; expected "
                f"a leftover Gateway removed first and THEN the EnvoyProxy"
            )
        cleanup = after_the_last_post(calls)
        deletes = [path for method, path in cleanup if method == "DELETE"]
        if deletes != [PROBE_GATEWAY_PATH, PROBE_ENVOYPROXY_PATH]:
            failures.append(
                f"{label}: the cleanup deleted {deletes}; expected the Gateway and THEN "
                f"its EnvoyProxy. Deleting the EnvoyProxy first leaves a live Gateway "
                f"whose parametersRef names nothing, and Envoy Gateway re-provisions it "
                f"from the controller's defaults"
            )
    return failures


def test_the_probe_deletes_its_gateway_then_its_envoyproxy_on_both_exit_paths(tmp_path):
    failures = envoy_probe_cleanup_failures(
        post_install_probe_script(nodeport_render(CHART, tmp_path)), tmp_path / "run"
    )
    assert failures == [], "\n".join(failures)


# ── A DELETED POD STILL CLEANS UP ────────────────────────────────────────────
# `sh` RUNNING AS PID 1 IGNORES SIGTERM UNLESS IT INSTALLS A HANDLER — the kernel
# drops a signal to PID 1 that has no handler — and a plain `sh` that dies of a
# signal does not run its EXIT trap either. So a hook pod deleted mid-probe (Argo
# terminating an operation, a node drain) dies on SIGKILL at the grace period with
# every probe object still standing. `trap 'exit 143' TERM INT` turns the signal
# into an ordinary exit, and the EXIT trap then runs the cleanup.
TERM_TRAP = "trap 'exit 143' TERM INT"
TERM_TRAP_LINE = re.compile(r"^[ ]*trap 'exit 143' TERM INT[ ]*$", re.MULTILINE)


def scripts_with_a_cleanup_trap(documents: list[dict]) -> dict[str, str]:
    """Every hook Job script in the render that carries `trap cleanup EXIT`, by Job name."""
    found = {}
    for job in of_kind(documents, "Job"):
        for container in job["spec"]["template"]["spec"]["containers"]:
            for argument in container.get("args") or []:
                if CLEANUP_TRAP.search(str(argument)):
                    found[name_of(job)] = str(argument)
    return found


def term_trap_failures(documents: list[dict], scratch: Path) -> list[str]:
    failures = []
    scripts = scripts_with_a_cleanup_trap(documents)
    if sorted(scripts) != sorted([PREFLIGHT_JOB, POST_INSTALL_PROBE_JOB]):
        failures.append(f"expected the two probe Jobs to carry a cleanup trap, found {sorted(scripts)}")
    for name, script in scripts.items():
        if not TERM_TRAP_LINE.search(script):
            failures.append(
                f"{name}: carries `trap cleanup EXIT` and no top-level `{TERM_TRAP}`, so a "
                f"deleted pod dies without running its cleanup"
            )
            continue
        # RUN, not read: the two trap lines as rendered, a cleanup that leaves a
        # mark, and a SIGTERM while the shell waits.
        run = scratch / name
        run.mkdir(parents=True, exist_ok=True)
        harness = run / "harness.sh"
        harness.write_text(
            'cleanup() { echo ran >"$SCRATCH/cleaned"; }\n'
            + CLEANUP_TRAP.search(script).group(0).strip() + "\n"
            + TERM_TRAP_LINE.search(script).group(0).strip() + "\n"
            + 'echo ready >"$SCRATCH/ready"\nsleep 30 &\nwait $!\n'
        )
        process = subprocess.Popen(
            [shutil.which("sh"), str(harness)],
            env={"PATH": os.environ.get("PATH", ""), "SCRATCH": str(run)},
        )
        for _ in range(200):
            if (run / "ready").exists():
                break
            time.sleep(0.02)
        process.send_signal(signal.SIGTERM)
        code = process.wait(timeout=10)
        if not (run / "cleaned").exists():
            failures.append(f"{name}: SIGTERM ended the script (exit {code}) and the cleanup never ran")
    return failures


def test_every_probe_job_cleans_up_when_its_pod_is_deleted(tmp_path):
    failures = term_trap_failures(adopter_render(), tmp_path)
    assert failures == [], "\n".join(failures)


def test_dropping_the_term_trap_reddens_the_gate_for_each_job(tmp_path):
    for index, template in enumerate(("envoy-gateway-probe.yaml", "preflight.yaml")):
        copy = tmp_path / str(index) / "chart"
        shutil.copytree(CHART, copy)
        path = copy / "templates" / template
        text = path.read_text()
        line = "              " + TERM_TRAP + "\n"
        assert text.count(line) == 1, f"the TERM trap moved in {template}"
        path.write_text(text.replace(line, ""))
        message = "\n".join(term_trap_failures(adopter_render(copy), tmp_path / str(index) / "run"))
        assert "no top-level" in message, message


def test_dropping_the_leftover_gateway_removal_reddens_the_cleanup_gate(tmp_path):
    copy = tmp_path / "chart"
    shutil.copytree(CHART, copy)
    path = copy / "templates" / "envoy-gateway-probe.yaml"
    text = path.read_text()
    line = '                remove "$gateways/$PROBE_NAME"\n'
    assert text.count(line) == 1, "the pre-clean moved; this red case is testing nothing"
    path.write_text(text.replace(line, ""))
    script = post_install_probe_script(nodeport_render(copy, tmp_path))
    message = "\n".join(envoy_probe_cleanup_failures(script, tmp_path / "run"))
    assert "a leftover Gateway removed first" in message, message


PREFLIGHT_CERTIFICATE_PATH = f"/apis/cert-manager.io/v1/namespaces/{RELEASE_NAMESPACE}/certificates/{PROBE_NAME}"
PREFLIGHT_SECRET_PATH = f"/api/v1/namespaces/{RELEASE_NAMESPACE}/secrets/{PROBE_NAME}"


def preflight_secret_failures(script: str, scratch: Path) -> list[str]:
    """The Secret cert-manager writes for the probe Certificate is deleted (ledger 1193).

    MEASURED 2026-09-30: the cert-manager arm deleted its Issuer and its Certificate
    and left Secret `preflight-probe` in the release namespace — cert-manager does not
    own the Secrets it writes unless a controller flag nobody here sets says so. The
    Secret is deleted AFTER the Certificate, because a Secret deleted while its
    Certificate stands is re-issued; and a Secret left by a killed Job is removed
    before the next Certificate is created, as every fixed-name object is.
    """
    failures = []
    for label, status in (("success", 0), ("failure", 1)):
        result, calls, _ = run_probe_function(script, "probe_cert_manager", scratch / label, status)
        if (result.returncode == 0) != (status == 0):
            failures.append(f"{label}: the harness exited {result.returncode}; {result.stderr}")
        sequence = [(method, path) for _, method, path in calls]
        certificate_post = [
            index for index, (method, path) in enumerate(sequence)
            if method == "POST" and path.endswith("/certificates")
        ]
        assert certificate_post, f"{label}: the cert-manager arm never created its Certificate: {sequence}"
        if ("DELETE", PREFLIGHT_SECRET_PATH) not in sequence[: certificate_post[0]]:
            failures.append(
                f"{label}: no DELETE of {PREFLIGHT_SECRET_PATH} before the Certificate is "
                f"created, so a Secret a killed Job left behind is never removed"
            )
        deletes = [path for method, path in after_the_last_post(calls) if method == "DELETE"]
        if PREFLIGHT_SECRET_PATH not in deletes:
            failures.append(
                f"{label}: the cleanup deleted {deletes} and never the probe Secret "
                f"{PREFLIGHT_SECRET_PATH}, which cert-manager wrote and nothing else deletes"
            )
        elif PREFLIGHT_CERTIFICATE_PATH not in deletes or deletes.index(
            PREFLIGHT_SECRET_PATH
        ) < deletes.index(PREFLIGHT_CERTIFICATE_PATH):
            failures.append(
                f"{label}: the cleanup deleted {deletes}; the Certificate must go before "
                f"its Secret, or cert-manager re-issues the Secret"
            )
    return failures


def test_the_preflight_deletes_the_secret_its_certificate_wrote_on_both_exit_paths(tmp_path):
    failures = preflight_secret_failures(preflight_script(adopter_render()), tmp_path)
    assert failures == [], "\n".join(failures)


# ── THE RED CASES FOR THE PROBE'S ENVOYPROXY, THE CLEANUP ORDER AND THE SECRET ─
# Each mutates ONE line of the shipped template and CALLS THE GATE, so a gate that
# cannot see its own defect reddens here rather than passing forever.


def mutated_chart(destination: Path, template: str, old: str, new: str) -> Path:
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    path = copy / "templates" / template
    text = path.read_text()
    assert text.count(old) == 1, f"{old!r} moved in {template}; this red case is now testing nothing"
    path.write_text(text.replace(old, new))
    return copy


PROBE_TEMPLATE = "envoy-gateway-probe.yaml"


def test_a_clusterip_probe_reddens_the_infrastructure_gate(tmp_path):
    """ClusterIP is always addressed, so it hides the no-load-balancer-controller case."""
    chart = mutated_chart(
        tmp_path,
        PROBE_TEMPLATE,
        '"envoyService" (dict "type" $envoyProxy.serviceType)',
        '"envoyService" (dict "type" "ClusterIP")',
    )
    message = "\n".join(probe_infrastructure_failures(nodeport_render(chart, tmp_path)))
    assert "provider.kubernetes.envoyService.type (edge 'NodePort', probe 'ClusterIP')" in message, message


def test_dropping_the_tolerations_from_the_probe_reddens_the_infrastructure_gate(tmp_path):
    chart = mutated_chart(
        tmp_path,
        PROBE_TEMPLATE,
        '{{- with (dig "pod" "tolerations" list $envoyProxy) }}{{ $_ := set $probePod "tolerations" . }}{{ end }}\n',
        "",
    )
    message = "\n".join(probe_infrastructure_failures(nodeport_render(chart, tmp_path)))
    assert "envoyDeployment.pod.tolerations[0]" in message, message


def test_re_adding_the_pin_to_the_probe_reddens_the_infrastructure_gate(tmp_path):
    chart = mutated_chart(
        tmp_path,
        PROBE_TEMPLATE,
        '"envoyService" (dict "type" $envoyProxy.serviceType)',
        '"envoyService" (dict "type" $envoyProxy.serviceType "patch" (dict "type" "StrategicMerge" "value" (dict "spec" (dict "ports" (list (dict "port" 443 "nodePort" 30443))))))',
    )
    message = "\n".join(probe_infrastructure_failures(nodeport_render(chart, tmp_path)))
    assert "the edge Service already holds that port" in message, message
    assert "carries an `envoyService.patch`" in message, message


def test_pointing_the_probe_back_at_edge_reddens_the_infrastructure_gate(tmp_path):
    """The shipped defect itself, restored."""
    chart = mutated_chart(
        tmp_path,
        PROBE_TEMPLATE,
        '"name":"$PROBE_NAME"}},',
        '"name":"{{ $listener.envoyProxy.name }}"}},',
    )
    message = "\n".join(probe_infrastructure_failures(nodeport_render(chart, tmp_path)))
    assert "the edge's own EnvoyProxy" in message, message
    assert "provided port" not in message and "already holds that port" in message, message


def test_a_cleanup_walked_oldest_first_reddens_both_cleanup_gates(tmp_path):
    # The success-path record, whole line: the `000` record above it carries the same
    # assignment after `&& ` (ledger 1263).
    chart = mutated_chart(
        tmp_path,
        PROBE_TEMPLATE,
        '\n                CREATED="$1 $CREATED"\n',
        '\n                CREATED="$CREATED $1"\n',
    )
    script = post_install_probe_script(nodeport_render(chart, tmp_path))
    assert any("NEWEST FIRST" in failure for failure in cleanup_failures(script))
    message = "\n".join(envoy_probe_cleanup_failures(script, tmp_path / "run"))
    assert "expected the Gateway and THEN its EnvoyProxy" in message, message


PREFLIGHT_TEMPLATE = "preflight.yaml"


def test_dropping_the_secret_from_the_cleanup_reddens_the_secret_gate(tmp_path):
    chart = mutated_chart(tmp_path, PREFLIGHT_TEMPLATE, '                CREATED="$CREATED $secret"\n', "")
    message = "\n".join(preflight_secret_failures(preflight_script(adopter_render(chart)), tmp_path / "run"))
    assert "never the probe Secret" in message, message


def test_dropping_the_secret_removal_reddens_the_secret_gate(tmp_path):
    chart = mutated_chart(tmp_path, PREFLIGHT_TEMPLATE, '                remove "$secret"\n', "")
    message = "\n".join(preflight_secret_failures(preflight_script(adopter_render(chart)), tmp_path / "run"))
    assert "before the Certificate is created" in message, message


def test_deleting_the_secret_before_its_certificate_reddens_the_secret_gate(tmp_path):
    """Recorded before the Certificate, the Secret is deleted first and re-issued."""
    chart = mutated_chart(
        tmp_path,
        PREFLIGHT_TEMPLATE,
        '                remove "$secret"\n',
        '                remove "$secret"\n                CREATED="$CREATED $secret"\n',
    )
    chart_text = (chart / "templates" / PREFLIGHT_TEMPLATE).read_text()
    (chart / "templates" / PREFLIGHT_TEMPLATE).write_text(
        chart_text.replace(
            '"$certificate_body"\n                CREATED="$CREATED $secret"\n',
            '"$certificate_body"\n',
        )
    )
    message = "\n".join(preflight_secret_failures(preflight_script(adopter_render(chart)), tmp_path / "run"))
    assert "the Certificate must go before its Secret" in message, message


def test_an_unnamed_secret_rule_reddens_the_preflight_rbac_gate(tmp_path):
    """Without `resourceNames` the preflight could read every Secret in the namespace."""
    chart = mutated_chart(
        tmp_path,
        "preflight-rbac.yaml",
        '    resourceNames: [{{ .Values.preflight.probeName | quote }}]\n',
        "",
    )
    failures = rbac_failures(adopter_render(chart), EXPECTED_OPERATORS_AT_R2)
    message = "\n".join(failures)
    assert "exactly ['create', 'delete', 'get']" in message, message
    assert "named rules scoped to {'': ['secrets']}, found {}" in message, message


# ── THE CONDITION READING, RUN RATHER THAN READ ──────────────────────────────
# A GATEWAY CARRIES TWO CONDITIONS NAMED `Programmed`, AND THEY ARE DIFFERENT FACTS.
# The OBJECT's means an address was assigned and the proxy replicas are available;
# each LISTENER's means its configuration was translated and sent to the data plane.
# Measured on kind-yadgar against `docker.io/envoyproxy/gateway:v1.9.1`, read-only:
#
#   object-level     Programmed=True  "Address assigned to the Gateway, 2/2 envoy
#                                      replicas available"
#   listener-level   Programmed=True  "Sending translated listener configuration to
#                                      the data plane"
#
# and `Programmed` appears four times in one Gateway's status. The matcher greps the
# whole response, so `Programmed=True` ALONE is satisfied by either.
#
# THE TWO COME APART ON THE PROOF'S OWN CLUSTER. `envoyProxy.serviceType` defaults to
# `LoadBalancer`, `example/values.yaml` deliberately does not restate it, and the
# bare-install proof runs where no load-balancer controller exists — so the OBJECT's
# `Programmed` goes False with reason `AddressNotAssigned`, the probe inherits that
# same EnvoyProxy and so inherits that same failure, and the listener still
# translates. A probe keyed on the condition alone reports SUCCESS there while the
# real `edge` Gateway stalls.
#
# THESE GATES RUN THE RENDERED MATCHER rather than reading it. A Python restatement
# of `sed | grep | grep | grep` is a second implementation, and a gate that agrees
# with its own restatement proves nothing about the shell that ships. So the function
# is lifted out of the rendered script verbatim, handed the needles the rendered
# `await` call hands it, and executed against constructed bodies.
#
# STIPULATED RATHER THAN MEASURED, and stated here as well as in the values file:
# that v1.9.1 sets the LISTENER's `Programmed=True` while address assignment fails
# was NOT reproduced. Closing it needs a Gateway created on a cluster with no
# load-balancer controller, which no read-only observation can stand in for. What IS
# measured is that both conditions exist under one name with the two messages above.


def gateway_body(
    object_status: str, object_message: str, listener_status: str, listener_message: str
) -> str:
    """The bytes `curl` writes to `$body` for a Gateway carrying these conditions. PURE.

    COMPACT JSON, as the API server writes it — `separators=(",", ":")` — because the
    matcher's first step splits on the literal `},{` and a body with spaces in it
    would not split at all. Same reasoning as `api_server_body` above.
    """
    return json.dumps(
        {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "envoy-gateway-probe", "namespace": "yadgar"},
            "spec": {"gatewayClassName": "eg"},
            "status": {
                "conditions": [
                    {
                        "type": "Accepted",
                        "status": "True",
                        "reason": "Accepted",
                        "message": "The Gateway has been scheduled by Envoy Gateway",
                    },
                    {
                        "type": "Programmed",
                        "status": object_status,
                        "reason": "Programmed" if object_status == "True" else "AddressNotAssigned",
                        "message": object_message,
                    },
                ],
                "listeners": [
                    {
                        "name": "probe",
                        "attachedRoutes": 0,
                        "conditions": [
                            {
                                "type": "Accepted",
                                "status": "True",
                                "reason": "Accepted",
                                "message": "Listener is accepted",
                            },
                            {
                                "type": "Programmed",
                                "status": listener_status,
                                "reason": "Programmed",
                                "message": listener_message,
                            },
                        ],
                    }
                ],
            },
        },
        separators=(",", ":"),
    )


ADDRESS_ASSIGNED = "Address assigned to the Gateway, 2/2 envoy replicas available"
LISTENER_TRANSLATED = "Sending translated listener configuration to the data plane"
NO_ADDRESS = "No addresses have been assigned to the Gateway"

# A FRESH GATEWAY WITH THE CONTROLLER AT ZERO: admitted, and never given a status.
FRESH_GATEWAY_BODY = json.dumps(
    {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": "envoy-gateway-probe", "namespace": "yadgar"},
        "spec": {"gatewayClassName": "eg"},
        "status": {},
    },
    separators=(",", ":"),
)

# Each case is (name, body, must the matcher ACCEPT it, why it is here).
CONDITION_READING_CASES = (
    (
        "programmed",
        gateway_body("True", ADDRESS_ASSIGNED, "True", LISTENER_TRANSLATED),
        True,
        "the status a healthy cluster writes. A matcher that refuses this is red on a "
        "healthy cluster, which is the class this chart refuses",
    ),
    (
        "listener-only",
        gateway_body("False", NO_ADDRESS, "True", LISTENER_TRANSLATED),
        False,
        "the OBJECT's `Programmed` False for want of an address and the LISTENER's "
        "True. `envoyProxy.serviceType` defaults to `LoadBalancer` and the proof runs "
        "where nothing provides one, so this is the proof's own configuration — a "
        "matcher that accepts it reports success while the real `edge` Gateway stalls",
    ),
    (
        "no-status",
        FRESH_GATEWAY_BODY,
        False,
        "the scaled-to-zero case: a fresh Gateway the controller never touched. A "
        "matcher that accepts it is the whole probe reading green with no controller",
    ),
)


def matcher_harness(script: str) -> str:
    """The rendered matcher, the needle the rendered script hands it, and nothing else.

    THE NEEDLES ARE TAKEN FROM THE `await` CALL SITE rather than retyped here, so a
    probe changed to demand something else is exercised as changed. PURE.
    """
    call = await_call(script)
    function = CONDITION_MATCHER.search(script)
    assert function, (
        "the rendered script defines no `condition_matches()`, so there is nothing to "
        "run and this gate would pass having executed nothing"
    )
    assignment = PROGRAMMED_MESSAGE_ASSIGNMENT.search(script)
    assert assignment, (
        "the rendered script assigns no PROGRAMMED_MESSAGE, so the probe requires no "
        "message and this gate would run a matcher the probe does not use"
    )
    return "\n".join(
        [
            "set -u",
            'body="$1"',
            assignment.group(0).strip(),
            textwrap.dedent(function.group(0)),
            " ".join(
                [
                    "condition_matches",
                    call.group("condition"),
                    call.group("status"),
                    '"' + call.group("message") + '"',
                ]
            ),
            "",
        ]
    )


def matcher_verdict(harness: Path, body: Path) -> int:
    """Whether the rendered matcher ACCEPTS `body`: its exit status, 0 for yes."""
    binary = shutil.which("sh")
    # NOT A SKIP, and ADR-0650 is why — the same decision `helm()` above makes.
    assert binary, (
        "no POSIX shell is on PATH. This gate RUNS the probe's own matcher, and the "
        "probe's container runs it under `sh` too — install one rather than letting "
        "this report a pass it did not earn"
    )
    return subprocess.run(
        [binary, str(harness), str(body)], capture_output=True, text=True
    ).returncode


def condition_reading_failures(script: str, tmp_path: Path) -> list[str]:
    """Every constructed body the rendered matcher reads the wrong way."""
    harness = tmp_path / "matcher.sh"
    harness.write_text(matcher_harness(script))
    failures = []
    for name, body, must_accept, why in CONDITION_READING_CASES:
        path = tmp_path / f"body-{name}.json"
        path.write_text(body)
        accepted = matcher_verdict(harness, path) == 0
        if accepted == must_accept:
            continue
        verb = "ACCEPTS" if accepted else "REFUSES"
        failures.append(
            f"the rendered matcher {verb} the {name} body and must not: {why}. The "
            f"body it read was {body}"
        )
    return failures


def test_the_probe_refuses_a_body_carrying_only_the_listeners_programmed(tmp_path):
    """R2: the three readings, through the shell the probe actually ships."""
    failures = condition_reading_failures(post_install_probe_script(adopter_render()), tmp_path)
    assert failures == [], "\n".join(failures)


def chart_whose_matcher_drops_the_message_stage(destination: Path) -> Path:
    """The reading gate's red case, and NOT AN INVENTED MUTATION.

    This restores the matcher exactly as it stood when the review found the defect:
    `Programmed=True` with no message required. It is at once the permanent red case
    and the demonstration against the real bug.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "envoy-gateway-probe.yaml"
    text = job.read_text()
    three_stage = (
        "                  | grep -E '\"status\":\"('\"$2\"')\"' \\\n"
        '                  | grep -qF "$3"\n'
    )
    assert three_stage in text, "the matcher moved; this red case is now testing nothing"
    two_stage = "                  | grep -Eq '\"status\":\"('\"$2\"')\"'\n"
    job.write_text(text.replace(three_stage, two_stage, 1))
    return copy


def test_a_matcher_without_the_message_stage_reddens_the_reading_gate(tmp_path):
    """The wide matcher put back: it accepts the body the real cluster produces."""
    script = post_install_probe_script(
        adopter_render(chart_whose_matcher_drops_the_message_stage(tmp_path))
    )
    failures = condition_reading_failures(script, tmp_path)
    message = "\n".join(failures)
    assert failures, (
        "the message stage was deleted and the reading gate passed, so a probe that "
        "reports success off the listener's condition would ship again"
    )
    assert "ACCEPTS the listener-only body" in message, message


def chart_with_an_empty_programmed_message(destination: Path) -> Path:
    """The key's own weakening direction: `grep -F ""` matches every line.

    A VALUES EDIT, NOT A TEMPLATE ONE, which is the objection to making a message a
    key at all. The gate answers it by BEHAVIOUR rather than by a literal: an empty
    needle cannot refuse anything, so the reading gate reddens on the same three
    bodies it always reads.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    values = copy / "values.yaml"
    text = values.read_text()
    line = "    programmedMessage: Address assigned to the Gateway\n"
    assert line in text, (
        "`preflight.envoyGateway.programmedMessage` moved; this red case is now "
        "testing nothing"
    )
    values.write_text(text.replace(line, '    programmedMessage: ""\n', 1))
    return copy


def test_an_empty_programmed_message_reddens_the_reading_gate(tmp_path):
    script = post_install_probe_script(
        adopter_render(chart_with_an_empty_programmed_message(tmp_path))
    )
    failures = condition_reading_failures(script, tmp_path)
    message = "\n".join(failures)
    assert failures, (
        "`programmedMessage` was emptied and the reading gate passed, so the third "
        "stage can be turned into a no-op by a values edit nothing catches"
    )
    assert "ACCEPTS the listener-only body" in message, message


# ── THE PROBE'S BOUND AND HELM'S HOOK BUDGET, WHICH ARE ONE CONSTRAINT ────────
# MEASURED ON BOTH PINS — helm 3.18.4 and 4.3.0 — `--timeout` is documented as "time
# to wait for any individual Kubernetes operation (like Jobs for hooks)" and defaults
# to `5m0s`. Helm's clock starts when the hook Job is CREATED, so scheduling and
# image pull come out of the same budget before the script's own clock starts.
#
# AND THE SCRIPT'S WORST CASE IS ITS BOUND TIMES ITS LOOPS. Every `create()` calls
# `remove()` first, and `remove()` loops to the SAME `TIMEOUT_SECONDS` that `await()`
# then loops to. So one bounded loop per `create` and one per `await` compose, plus
# the request time of the calls themselves, which no value bounds. The loops are
# COUNTED OFF THE RENDERED SCRIPT rather than written here as a constant: the probe
# gained a second `create` when it gained its own EnvoyProxy (ledger 1189), and a
# constant would have gone on describing the script it used to be.
#
# WHAT IS LOST WHEN HELM GIVES UP FIRST IS THE MESSAGE, NOT THE GATEWAY. Helm
# leaves the Job alone, so the pod runs on to its own `activeDeadlineSeconds`
# (ledger 1224) and the trap still deletes what it made. The operator reads `timed
# out waiting for the condition` instead of the probe naming Envoy Gateway, which is
# exactly what ruling 10 asks the probe to do. `test_hook_deadlines.py` checks that
# each deadline, plus its pod's grace, ends inside the documented budget.
#
# THE BOUND IS NOT LOWERED TO FIT. `Programmed` includes replica availability, so a
# cold cluster may genuinely need 300s, and a bound cut to fit helm's default would
# reintroduce red-on-healthy. The budget is documented instead, and this gate is what
# stops the two diverging in silence.
INSTALL_BUDGET_MARGIN_SECONDS = 300

# The calls that run a bounded loop: a `create` (its `remove`), an explicit
# `remove`, and an `await`. A PATH REMOVED TWICE WAITS ONCE: after the first
# `remove` returns, the object is gone and nothing re-creates it, so the second
# answers 404 on its first GET. So removals count by DISTINCT PATH, awaits by call.
REMOVAL_CALL = re.compile(r'^[ ]*(?:create|remove) "(?P<path>[^"]+)"', re.MULTILINE)
AWAIT_LOOP_CALL = re.compile(r'^[ ]*await "', re.MULTILINE)

# Two creates (the EnvoyProxy and the Gateway) and one await, at R2. Asserted, so the
# count the budget is computed from cannot fall to zero unseen.
EXPECTED_BOUNDED_LOOPS_PER_RUN = 3


def bounded_loops_per_run(script: str) -> int:
    removed = {m.group("path") for m in REMOVAL_CALL.finditer(script) if m.group("path") != "$1"}
    return len(removed) + len(AWAIT_LOOP_CALL.findall(script))

# The bound, read off the RENDERED script, never off the values literal beside it.
PROBE_BOUND = re.compile(r"^\s*TIMEOUT_SECONDS=(?P<seconds>\d+)\s*$", re.MULTILINE)

# `--timeout <duration>` as helm takes it. A bare `--timeout` with no duration after
# it — the prose mentioning the flag — is not a statement of a budget and is skipped.
TIMEOUT_FLAG = re.compile(r"--timeout\s+(?P<budget>\d+)(?P<unit>[smh])\b")
SECONDS_PER_UNIT = {"s": 1, "m": 60, "h": 3600}

# Where the budget must be stated, and the least number of statements each file must
# carry. A MINIMUM rather than an equality, so prose may repeat it — but zero is
# refused, because a gate that found no statement would pass having compared nothing.
BUDGET_IS_STATED_IN = {"README.md": 1, "example/values.yaml": 1}


def install_budget_failures(script: str, stated: dict[str, str]) -> list[str]:
    """Whether every documented `--timeout` covers the probe's composed bound. PURE.

    `stated` maps each file's name to its text, so the red cases below can hand this
    a mutated document without writing one to disk.
    """
    failures = []
    bound = PROBE_BOUND.search(script)
    assert bound, (
        "the rendered probe script sets no TIMEOUT_SECONDS, so it carries no bound "
        "and this gate would pass having compared nothing"
    )
    seconds = int(bound.group("seconds"))
    loops = bounded_loops_per_run(script)
    assert loops == EXPECTED_BOUNDED_LOOPS_PER_RUN, (
        f"the rendered probe script runs {loops} bounded loops and this suite expects "
        f"{EXPECTED_BOUNDED_LOOPS_PER_RUN}; the documented budget is computed from them"
    )
    required = loops * seconds + INSTALL_BUDGET_MARGIN_SECONDS

    for name, minimum in BUDGET_IS_STATED_IN.items():
        found = list(TIMEOUT_FLAG.finditer(stated[name]))
        if len(found) < minimum:
            failures.append(
                f"{name} states `--timeout <duration>` {len(found)} times and must "
                f"state it at least {minimum}. The probe bounds itself at {seconds}s "
                f"and helm's own default is 300s, so an install that is handed no "
                f"budget aborts before the probe can name Envoy Gateway"
            )
            continue
        for match in found:
            budget = int(match.group("budget")) * SECONDS_PER_UNIT[match.group("unit")]
            if budget >= required:
                continue
            failures.append(
                f"{name} documents `--timeout {match.group('budget')}"
                f"{match.group('unit')}` = {budget}s, and the probe needs "
                f"{required}s: {loops} composed loops of {seconds}s "
                f"plus {INSTALL_BUDGET_MARGIN_SECONDS}s for scheduling, image pull "
                f"and request time. Helm aborts first, and the operator reads `timed "
                f"out waiting for the condition` instead of the probe's diagnostic"
            )
    return failures


def documented_budgets() -> dict[str, str]:
    """The two files the budget is stated in, as they stand."""
    return {
        "README.md": README.read_text(),
        "example/values.yaml": ADOPTER_VALUES.read_text(),
    }


def test_the_documented_install_budget_covers_the_probes_bound():
    """R2: the bound off the rendered script, the budget off the two documents."""
    failures = install_budget_failures(
        post_install_probe_script(adopter_render()), documented_budgets()
    )
    assert failures == [], "\n".join(failures)


def test_documenting_helms_own_default_reddens_the_budget_gate():
    """The red case: the budget cut to the default the measurement says is too small."""
    stated = documented_budgets()
    original = stated["README.md"]
    stated["README.md"] = original.replace("--timeout 25m", "--timeout 5m")
    assert stated["README.md"] != original, (
        "README.md no longer spells the budget `--timeout 25m`, so this red case "
        "replaced nothing and is now testing whatever the unmutated file says"
    )
    failures = install_budget_failures(post_install_probe_script(adopter_render()), stated)
    message = "\n".join(failures)
    assert failures, "the documented budget was cut to helm's default and the gate passed"
    assert "README.md documents `--timeout 5m` = 300s" in message, message


def test_a_budget_stated_nowhere_reddens_the_budget_gate():
    """The gate cannot pass having found no statement."""
    stated = documented_budgets()
    original = stated["example/values.yaml"]
    stated["example/values.yaml"] = original.replace("--timeout 25m", "")
    assert stated["example/values.yaml"] != original, (
        "example/values.yaml no longer spells the budget `--timeout 25m`, so this red "
        "case deleted nothing and is now testing whatever the unmutated file says"
    )
    failures = install_budget_failures(post_install_probe_script(adopter_render()), stated)
    message = "\n".join(failures)
    assert failures, "the budget was deleted from example/values.yaml and the gate passed"
    assert "example/values.yaml states `--timeout <duration>` 0 times" in message, message


def chart_whose_probe_outlives_the_documented_budget(destination: Path) -> Path:
    """The other knob: the bound raised past what the documented budget covers."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    values = copy / "values.yaml"
    text = values.read_text()
    line = "    timeoutSeconds: 300\n"
    assert line in text, (
        "`preflight.envoyGateway.timeoutSeconds` moved; this red case is now testing "
        "nothing"
    )
    values.write_text(text.replace(line, "    timeoutSeconds: 600\n", 1))
    return copy


def test_raising_the_bound_past_the_documented_budget_reddens_the_gate(tmp_path):
    """THE CONSTRAINT HAS TWO KNOBS, and moving either one alone must redden."""
    script = post_install_probe_script(
        adopter_render(chart_whose_probe_outlives_the_documented_budget(tmp_path))
    )
    failures = install_budget_failures(script, documented_budgets())
    message = "\n".join(failures)
    assert failures, "the probe's bound was doubled and the documented budget still passed"
    assert "the probe needs 2100s" in message, message


def post_install_rbac_failures(documents: list[dict], expected: list[str]) -> list[str]:
    """The post-install triple, through the SAME hardened check the preflight's uses."""
    return rbac_failures(
        documents,
        expected,
        objects=post_install_probe_objects,
        job_of=post_install_probe_job,
        rules_for=POST_INSTALL_PROBE_RULES,
        job_name=POST_INSTALL_PROBE_JOB,
        named_rules_for=POST_INSTALL_PROBE_RULES,
        unnamed_verbs=POST_INSTALL_UNNAMED_VERBS,
        named_resource=POST_INSTALL_PROBE_NAME,
    )


def test_the_post_install_probe_role_carries_create_get_delete_and_never_list():
    """`create`, `get`, `delete` on GATEWAYS — a different kind from the preflight's."""
    failures = post_install_rbac_failures(adopter_render(), EXPECTED_POST_INSTALL_OPERATORS_AT_R2)
    assert failures == [], "\n".join(failures)


def chart_with_list_on_the_probe_role(destination: Path) -> Path:
    """The verb gate's red case: `list` added back."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    rbac = copy / "templates" / "envoy-gateway-probe-rbac.yaml"
    text = rbac.read_text()
    line = '    verbs: ["create"]\n'
    assert line in text, "the verb list moved; this red case is now testing nothing"
    rbac.write_text(text.replace(line, '    verbs: ["create", "list"]\n', 1))
    return copy


def test_a_fourth_verb_reddens_the_post_install_rbac_gate(tmp_path):
    failures = post_install_rbac_failures(
        adopter_render(chart_with_list_on_the_probe_role(tmp_path)),
        EXPECTED_POST_INSTALL_OPERATORS_AT_R2,
    )
    message = "\n".join(failures)
    assert failures, "`list` was added to the probe Role and the verb gate passed"
    assert "exactly ['create']" in message, message


# ── NO PROBE RULE CAN REACH THE EDGE'S OWN OBJECTS ───────────────────────────
# The probe runs in the release namespace beside Gateway `edge` and EnvoyProxy
# `edge`. Any verb but `create` that is not NAMED to the probe's own objects lets
# a compromised or buggy probe read or delete them — and deleting `edge` takes the
# whole front door down.


def edge_reach_failures(documents: list[dict]) -> list[str]:
    """Every probe Role rule that could act on an existing object is named, never to edge. PURE."""
    failures = []
    listener = of_kind(documents, "Gateway")
    proxies = of_kind(documents, "EnvoyProxy")
    edge_names = {name_of(d) for d in listener + proxies}
    assert edge_names, "the render carries no edge Gateway or EnvoyProxy to protect"
    for role in of_kind(preflight_objects(documents) + post_install_probe_objects(documents), "Role"):
        for rule in role.get("rules") or []:
            verbs = set(rule.get("verbs") or [])
            if verbs <= {"create"}:
                continue
            names = rule.get("resourceNames")
            if not names:
                if set(rule.get("apiGroups") or []) & {"gateway.networking.k8s.io", "gateway.envoyproxy.io"}:
                    failures.append(
                        f"{name_of(role)}: {sorted(verbs)} on {rule.get('resources')} is not "
                        f"named, so it reaches the edge's own {sorted(edge_names)}"
                    )
            elif set(names) & edge_names:
                failures.append(f"{name_of(role)}: a rule names the edge's own {sorted(set(names) & edge_names)}")
    return failures


def test_no_probe_rule_can_touch_the_edge():
    failures = edge_reach_failures(adopter_render())
    assert failures == [], "\n".join(failures)


def test_an_unnamed_get_delete_rule_reddens_the_edge_gate(tmp_path):
    copy = tmp_path / "chart"
    shutil.copytree(CHART, copy)
    rbac = copy / "templates" / "envoy-gateway-probe-rbac.yaml"
    text = rbac.read_text()
    line = "    resourceNames: [{{ $probe.probeName | quote }}]\n"
    assert text.count(line) == 2, "the named rules moved; this red case is testing nothing"
    rbac.write_text(text.replace(line, "", 1))
    documents = adopter_render(copy)
    message = "\n".join(edge_reach_failures(documents))
    assert "is not named, so it reaches the edge's own" in message, message
    assert post_install_rbac_failures(documents, EXPECTED_POST_INSTALL_OPERATORS_AT_R2)


def chart_with_the_probe_bound_to_cluster_admin(destination: Path) -> Path:
    """The wiring gate's red case, and it renders NO extra object at all."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    rbac = copy / "templates" / "envoy-gateway-probe-rbac.yaml"
    text = rbac.read_text()
    block = '  kind: Role\n  {{- dict "name" $probe.serviceAccountName | toYaml | nindent 2 }}'
    assert block in text, "the roleRef moved; this red case is now testing nothing"
    rbac.write_text(text.replace(block, "  kind: ClusterRole\n  name: cluster-admin", 1))
    return copy


def test_binding_the_probe_to_cluster_admin_reddens_the_wiring_gate(tmp_path):
    documents = adopter_render(chart_with_the_probe_bound_to_cluster_admin(tmp_path))
    census = of_kind(post_install_probe_objects(documents), "ClusterRole")
    assert census == [], (
        "binding to the built-in `cluster-admin` rendered a ClusterRole object, so "
        "this red case no longer demonstrates what it was written for"
    )
    failures = post_install_rbac_failures(documents, EXPECTED_POST_INSTALL_OPERATORS_AT_R2)
    message = "\n".join(failures)
    assert failures, "the probe was bound to cluster-admin and the wiring gate passed"
    assert "'kind': 'Role'" in message, message


def test_the_probe_and_its_triple_are_post_install_hooks_at_ordered_weights():
    """The Job is a `post-install` hook and its own triple sits BELOW it.

    THE PHASE IS THE ORDERING. This Job runs once the release's objects exist,
    the GatewayClass among them — which a weight cannot express, and which is the
    whole reason a pre-install Envoy Gateway probe could not be built.

    `test_bootstrap.py`'s chart-wide hook gate owns the COUNTS of Jobs, RBAC objects
    and weight positions per phase. What is asserted here is this Job's own shape.
    """
    mine = post_install_probe_objects(adopter_render())
    assert mine, "the adopter render carries no post-install probe objects at all"

    weights = {}
    for document in mine:
        annotations = annotations_of(document)
        assert annotations.get("helm.sh/hook") == POST_INSTALL, (
            f"{name_of(document)} ({document.get('kind')}) is a hook in phase "
            f"{annotations.get('helm.sh/hook')!r}; this probe is {POST_INSTALL}"
        )
        assert annotations.get("helm.sh/hook-delete-policy") == "before-hook-creation", (
            f"{name_of(document)} does not carry `hook-delete-policy: "
            f"before-hook-creation`, so its second install meets an immutable object"
        )
        weight = annotations.get("helm.sh/hook-weight")
        assert isinstance(weight, str), (
            f"{name_of(document)} renders a hook-weight of type "
            f"{type(weight).__name__}, not str. Annotations are map[string]string, so "
            f"an unquoted integer does not decode — and the failure arrives at apply time"
        )
        weights[(document.get("kind"), name_of(document))] = int(weight)

    job_weight = weights[("Job", POST_INSTALL_PROBE_JOB)]
    triple = {
        weight
        for (kind, _), weight in weights.items()
        if kind in {"ServiceAccount", "Role", "RoleBinding"}
    }
    assert triple and max(triple) < job_weight, (
        f"the probe triple's weights {sorted(triple)} do not all sit BELOW the Job's "
        f"{job_weight}, so the Job can be admitted before its identity exists"
    )


def test_the_probe_body_generates_nothing_inside_itself():
    """The trap this chart has met once, asserted for the second Job too.

    A generator called as `$(...)` INSIDE A HEREDOC cannot fail the run: command
    substitution DISCARDS the exit status, so `set -e` never sees it.
    """
    bodies = probe_request_bodies(post_install_probe_script(adopter_render()))
    assert len(bodies) == EXPECTED_PROBE_REQUEST_BODIES, bodies
    for body in bodies:
        assert "$(" not in json.dumps(body), (
            f"the probe's request body generates inside itself: {body}. Command "
            f"substitution discards the exit status, so a generator that fails there "
            f"posts an empty value and the Job reports success"
        )


def test_the_probe_image_is_pinned_by_digest_and_is_the_preflights_own():
    """ONE IMAGE KEY FOR BOTH JOBS, and it is pinned by digest.

    A tag is a MOVING pointer. A second key would be two sources for one decision
    and the digest pin would have to be moved twice.
    """
    documents = adopter_render()
    job = post_install_probe_job(documents)
    assert job is not None
    containers = (((job.get("spec") or {}).get("template") or {}).get("spec") or {})["containers"]
    assert len(containers) == EXPECTED_PREFLIGHT_CONTAINERS, (
        f"expected {EXPECTED_PREFLIGHT_CONTAINERS} container on the probe Job, found "
        f"{[container.get('name') for container in containers]}"
    )
    assert DIGEST_PINNED.match(containers[0]["image"]), (
        f"the probe image {containers[0]['image']!r} is not pinned by digest"
    )
    preflight = preflight_job(documents)
    assert preflight is not None
    assert containers[0]["image"] == (
        ((preflight["spec"]["template"]["spec"])["containers"][0]["image"])
    ), "the two probe Jobs no longer read one image key, so a digest bump moves one of them"


def test_preflight_enabled_false_drops_both_jobs(tmp_path):
    """ONE KEY DROPS BOTH, and `README.md` and `example/values.yaml` both say so.

    A CLAIM IN PROSE THAT NO RENDER CHECKS IS THE SHAPE THIS REPOSITORY EXISTS TO
    CATCH. `preflight.enabled` guards the pre-install Job, its triple, the
    post-install Job and its triple, and an adopter reading either file is told that
    setting it false is how the diagnostic is dropped. Asserted over R2, where both
    Jobs otherwise render, so the zero here is the key's doing and not the tie's.

    ITS RED CASE IS THE KEY AT ITS DEFAULT, which every other case in this file
    renders: `test_the_two_probe_jobs_own_disjoint_object_sets` requires both sets
    NON-EMPTY over exactly this render with the key untouched, so a guard that
    stopped gating either Job reddens there.
    """
    values = overrides(tmp_path / "preflight-off.yaml", "preflight:\n  enabled: false\n")
    documents = adopter_render(CHART, "-f", str(values))
    assert preflight_objects(documents) == [], (
        "`preflight.enabled: false` left pre-install preflight objects in the render: "
        f"{sorted((document.get('kind'), name_of(document)) for document in preflight_objects(documents))}"
    )
    assert post_install_probe_objects(documents) == [], (
        "`preflight.enabled: false` left post-install probe objects in the render: "
        f"{sorted((document.get('kind'), name_of(document)) for document in post_install_probe_objects(documents))}"
    )


def chart_with_the_gateway_tie_hardcoded_true(destination: Path) -> Path:
    """The second pair's red case: the tie stops following `gatewayListener.create`."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    partial = copy / "templates" / "_preflight.tpl"
    text = partial.read_text()
    line = '      "tied" $context.Values.gatewayListener.create'
    assert line in text, "the gateway tie moved; this red case is now testing nothing"
    partial.write_text(text.replace(line, '      "tied" true', 1))
    return copy


def test_a_gateway_tie_that_stops_following_its_toggle_reddens_the_agreement_gate(tmp_path):
    """Flip one member of the second pair without the other."""
    copy = chart_with_the_gateway_tie_hardcoded_true(tmp_path)
    off_values = overrides(
        tmp_path / "gateway-listener-off.yaml", "gatewayListener:\n  create: false\n"
    )
    off = post_install_probe_objects(adopter_render(copy, "-f", str(off_values)))
    assert off, (
        "the tie was hardcoded true, so the probe should have rendered a Job with "
        "`gatewayListener.create` false, and the agreement gate saw nothing"
    )


# ── THE RESPONSE THE MATCHER READS, AND WHO DECIDES ITS SHAPE ────────────────
# THE API SERVER PRETTY-PRINTS FOR ANY CLIENT WHOSE `User-Agent` BEGINS WITH
# `curl`, AND `preflight.image` IS `curlimages/curl`. Measured in-cluster against
# kind-yadgar (Kubernetes v1.36.1), one pod, three requests to one URL:
#
#   default agent (curl/…)   12 lines
#   ?pretty=false             1 line
#   a non-curl agent          1 line
#
# WHAT IT COST. cert-manager issued the probe Certificate in about one second —
# `Ready=True` at t=1s, Secret created — and the preflight Job still failed at its
# 120-second bound reporting that cert-manager's CONTROLLER was not running. The
# post-install probe failed identically beside an `edge` Gateway reading
# `Programmed=True`. Both Jobs report the one thing that was not wrong.
#
# THE MATCHER IS NOT AT FAULT AND IS NOT WHAT CHANGES. `condition_matches` is a
# LINE matcher over a body it splits on the literal `},{`, and a pretty body
# defeats it TWICE OVER with no grep fix for either half:
#
#   1. `"type": "Ready"` carries a space after the colon, so the needle
#      `'"type":"Ready"'` matches nothing at all.
#   2. `type` and `status` land on SEPARATE LINES, so no single line the pipeline
#      sees can carry both — the `grep | grep` chain cannot succeed however the
#      needles are written.
#
# So the three gates below are three different jobs and only the middle one moves
# when the fix lands:
#
#   THE REASON      the lifted matcher REFUSES a pretty body whose condition is
#                   present. True before the fix and after it, forever. It is why
#                   the request layer has to guarantee compact.
#   THE END TO END  the lifted `request()` and the lifted `condition_matches()`
#                   run together against a fake `curl` that implements the API
#                   SERVER's own pretty rule. RED before the fix, green after.
#   THE ARGV        the properties the fix rests on, read off what `curl` was
#                   actually called with: an agent that cannot trigger the rule,
#                   `pretty=false` on every request, the right join character, and
#                   a URL that does not grow across polls.
#
# EVERY ONE OF THEM RUNS THE RENDERED SHELL. A grep for `pretty=false` in a
# template is not evidence the probe works: `case "$path" in *?*)` — the escape
# dropped — sends EVERY path down the `&` branch and requests
# `/apis/…&pretty=false`, and a template grep passes that.

# BOTH CALL SITES, BY NAME. `condition_matches` and `request` are DUPLICATED in the
# two templates rather than shared, so a fix in one leaves the class alive in the
# other. The gates below iterate this map and the count is asserted, so deleting
# half the fix reddens rather than quietly passing.
EXPECTED_MATCHING_SCRIPTS = 2

# The agent the templates set, read off the rendered script. Optional by design:
# the red cases below delete it.
USER_AGENT_ASSIGNMENT = re.compile(r"^[ ]*USER_AGENT=.*$", re.MULTILINE)


# The rendered `request()`, lifted the way `CONDITION_MATCHER` lifts the matcher.
REQUEST_FUNCTION = re.compile(
    r"^(?P<indent>[ ]*)request\(\) \{\n(?:.*\n)*?(?P=indent)\}$",
    re.MULTILINE,
)

# The preflight's `await` calls. A SECOND REGEX RATHER THAN A WIDENING OF
# `AWAIT_CALL`, which requires a quoted message and a quoted operator: the
# preflight passes no message at all, quotes its status on one arm
# (`"True|False"`) and not on the other, and quotes neither operator.
PREFLIGHT_AWAIT_CALL = re.compile(
    r'^[ ]*await\s+"(?P<path>[^"]+)"\s+(?P<condition>\w+)\s+'
    r'"?(?P<status>[^"\s]+)"?\s+(?P<operator>\S+)\s*$',
    re.MULTILINE,
)

# `curl`'s own default agent, restated so the fake below is the real client's
# stand-in rather than a convenient one. It is the value that triggers the rule.
CURLS_OWN_AGENT = "curl/8.16.0"

# The two agents the API server pretty-prints for. Asserted as PROPERTIES of
# whatever agent the templates choose rather than against a literal: a chart that
# picked `curl-platform-preflight` would satisfy any grep for its own new string
# and still be pretty-printed on every request.
PRETTY_PRINTING_AGENT_PREFIX = "curl"
PRETTY_PRINTING_AGENT_SUBSTRING = "mozilla"

# A path that already carries a query, and the one the probes actually use.
# `?dryRun=All` is the mariadb arm's, so the join character is a real case and not
# a hypothetical one.
PATH_WITH_A_QUERY = "/apis/k8s.mariadb.com/v1alpha1/namespaces/yadgar/mariadbs?dryRun=All"
PATH_WITHOUT_A_QUERY = "/apis/cert-manager.io/v1/namespaces/yadgar/certificates/preflight-probe"

# A message no implementation could plausibly contain, for the bodies this suite
# builds itself. The estate's fixture rule: never the real constant.
BODY_SENTINEL = "sentinel-of-the-body"

# One DELETE, two GETs of one path, and a POST to a path that already carries a
# query. Asserted, so a gate cannot report a pass having examined fewer.
EXPECTED_DRIVEN_REQUESTS = 4


def matching_scripts(documents: list[dict]) -> dict[str, str]:
    """The two rendered scripts that carry a `condition_matches`, BY NAME.

    Named rather than collected, so a gate cannot pass by having found one.
    """
    scripts = {
        "preflight": preflight_script(documents),
        "envoy-gateway-probe": post_install_probe_script(documents),
    }
    assert len(scripts) == EXPECTED_MATCHING_SCRIPTS, (
        f"this suite knows {len(scripts)} scripts carrying the matcher and the "
        f"chart has {EXPECTED_MATCHING_SCRIPTS}"
    )
    for name, script in scripts.items():
        assert CONDITION_MATCHER.search(script), (
            f"the rendered {name} script defines no `condition_matches()`, so the "
            f"gates below would examine nothing for it"
        )
        assert REQUEST_FUNCTION.search(script), (
            f"the rendered {name} script defines no `request()`, so the gates below "
            f"would examine nothing for it"
        )
    return scripts


def condition_body(condition: str, status: str, message: str) -> dict:
    """An object carrying the condition an `await` waits for, and a decoy beside it.

    THE DECOY IS NOT DECORATION. A body holding one condition is matched by a
    pipeline that ignores the type entirely, so it cannot tell a reader of `type`
    from a reader of nothing.
    """
    return {
        "apiVersion": "probe.invalid/v1",
        "kind": "Probe",
        "metadata": {"name": "preflight-probe", "namespace": RELEASE_NAMESPACE},
        "status": {
            "conditions": [
                {
                    "type": "NotTheOneWaitedFor",
                    "status": "Unknown",
                    "reason": "NotTheOneWaitedFor",
                    "message": BODY_SENTINEL,
                },
                {
                    "type": condition,
                    "status": status,
                    "reason": condition,
                    "message": message,
                },
            ]
        },
    }


def healthy_cases(name: str, script: str) -> list[tuple[str, str, dict]]:
    """For each `await` the script makes: (label, the matcher call, a body that satisfies it).

    THE NEEDLES ARE TAKEN FROM THE CALL SITE rather than retyped, so a probe changed
    to demand something else is exercised as changed. PURE.
    """
    if name == "envoy-gateway-probe":
        call = await_call(script)
        return [
            (
                f"{name}/{call.group('condition')}",
                " ".join(
                    [
                        "condition_matches",
                        call.group("condition"),
                        call.group("status"),
                        '"' + call.group("message") + '"',
                    ]
                ),
                json.loads(
                    gateway_body("True", ADDRESS_ASSIGNED, "True", LISTENER_TRANSLATED)
                ),
            )
        ]

    cases = []
    for call in PREFLIGHT_AWAIT_CALL.finditer(script):
        status = call.group("status")
        # `True|False` is an alternation the matcher hands to `grep -E`. The body
        # carries ONE of them, and the first is what a healthy cluster writes.
        cases.append(
            (
                f"{name}/{call.group('operator')}",
                " ".join(
                    [
                        "condition_matches",
                        call.group("condition"),
                        "'" + status + "'",
                    ]
                ),
                condition_body(call.group("condition"), status.split("|")[0], BODY_SENTINEL),
            )
        )
    assert cases, (
        f"the rendered {name} script makes no `await` call this suite can read, so "
        f"these gates would run the matcher against no needle at all"
    )
    return cases


def compact(body: dict) -> str:
    """The bytes the API server writes for a client it does not pretty-print for."""
    return json.dumps(body, separators=(",", ":"))


def pretty(body: dict) -> str:
    """The bytes it writes for one it does.

    `json.MarshalIndent(obj, "", "  ")` is what `k8s.io/apiserver` calls, and
    `indent=2` is its Python spelling: a space after every `:`, and one field per
    line. Both halves of the defect are in that sentence.
    """
    return json.dumps(body, indent=2)


def matcher_only_harness(script: str, call: str) -> str:
    """The lifted matcher and nothing else, run against a body named on argv."""
    function = CONDITION_MATCHER.search(script)
    assert function, "the rendered script defines no `condition_matches()`"
    lines = ["set -u", 'body="$1"']
    assignment = PROGRAMMED_MESSAGE_ASSIGNMENT.search(script)
    if assignment:
        lines.append(assignment.group(0).strip())
    lines += [textwrap.dedent(function.group(0)), call, ""]
    return "\n".join(lines)


# The fake `curl`, and it implements THE API SERVER'S RULE rather than the probe's
# wishes. `k8s.io/apiserver/pkg/endpoints/handlers/negotiation` reads an explicit
# `pretty` query parameter first and falls back to the agent, pretty-printing when
# it begins with `curl` or contains `mozilla` in any case. A fake that only honoured
# `pretty=false` would report the agent half of the fix as working whether it was
# there or not.
#
# A SHELL FUNCTION, so it shadows the real binary on PATH inside the lifted
# `request()` — including as the last element of its `printf | curl` pipeline.
FAKE_CURL = r"""
curl() {
  printf -- '--CALL--\n' >>"$RECORD"
  for word in "$@"; do printf '%s\n' "$word" >>"$RECORD"; done

  agent=''
  out=''
  url=''
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --user-agent|-A) agent="$2"; shift 2 ;;
      --header|-H)
        case "$2" in
          [Uu]ser-[Aa]gent:*) agent="${2#*:}"; agent="${agent# }" ;;
        esac
        shift 2 ;;
      --output|-o) out="$2"; shift 2 ;;
      --cacert|--request|-X|--write-out|-w|--data-binary|-d|--max-time|--connect-timeout) shift 2 ;;
      -*) shift ;;
      *) url="$1"; shift ;;
    esac
  done

  [ -n "$out" ] || { printf '000'; return 1; }
  [ -n "$url" ] || { printf '000'; return 1; }
  [ -n "$agent" ] || agent="$CURLS_OWN_AGENT"

  chosen="$COMPACT_BODY"
  case "$url" in
    *pretty=false*) chosen="$COMPACT_BODY" ;;
    *pretty=true*) chosen="$PRETTY_BODY" ;;
    *)
      lowered="$(printf '%s' "$agent" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
      case "$agent" in
        curl*) chosen="$PRETTY_BODY" ;;
        *) case "$lowered" in *mozilla*) chosen="$PRETTY_BODY" ;; esac ;;
      esac
      ;;
  esac

  cat "$chosen" >"$out"
  printf '200'
}
"""


REQUEST_TIMEOUT_ASSIGNMENTS = re.compile(
    r"^[ ]*(?:REQUEST_MAX_TIME|CONNECT_TIMEOUT)=\d+$", re.MULTILINE
)


def request_harness(script: str, driver: str) -> str:
    """The lifted `request()` and `condition_matches()` over the fake API server.

    Everything the lifted text reads — `$api`, `$sa`, `$token`, `$body` — is bound
    here exactly as the Job's own preamble binds it. PURE.
    """
    request = REQUEST_FUNCTION.search(script)
    matcher = CONDITION_MATCHER.search(script)
    assert request and matcher, "the rendered script is missing `request()` or the matcher"
    agent = USER_AGENT_ASSIGNMENT.search(script)
    lines = [
        "set -u",
        f'api="{THE_API}"',
        'sa="/var/run/secrets/kubernetes.io/serviceaccount"',
        f'ns="{RELEASE_NAMESPACE}"',
        'token="a-token-the-fake-never-reads"',
        'body="$SCRATCH/answer"',
        'STATUS=""',
        FAKE_CURL,
    ]
    # ABSENT IS NOT AN ERROR HERE. Before the fix there is no assignment, and this
    # harness has to RUN in that state — that is the whole point of the red case.
    if agent:
        lines.append(agent.group(0).strip())
    assignment = PROGRAMMED_MESSAGE_ASSIGNMENT.search(script)
    if assignment:
        lines.append(assignment.group(0).strip())
    # The request timeouts `request()` passes to curl (ledger 1224), bound as the
    # Job's preamble binds them, so `set -u` does not stop the lifted function.
    lines += [m.group(0).strip() for m in REQUEST_TIMEOUT_ASSIGNMENTS.finditer(script)]
    lines += [
        textwrap.dedent(request.group(0)),
        textwrap.dedent(matcher.group(0)),
        driver,
        "",
    ]
    return "\n".join(lines)


def run_harness(harness: Path, scratch: Path, body: dict, *arguments: str):
    """Run a harness with the fake API server's two renderings of `body` in hand."""
    binary = shutil.which("sh")
    # NOT A SKIP, and ADR-0650 is why — the same decision `helm()` above makes.
    assert binary, (
        "no POSIX shell is on PATH. These gates RUN the probe's own request path, "
        "and the probe's container runs it under `sh` too"
    )
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "compact.json").write_text(compact(body))
    (scratch / "pretty.json").write_text(pretty(body))
    record = scratch / "argv"
    record.write_text("")
    return subprocess.run(
        [binary, str(harness), *arguments],
        capture_output=True,
        text=True,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SCRATCH": str(scratch),
            "RECORD": str(record),
            "COMPACT_BODY": str(scratch / "compact.json"),
            "PRETTY_BODY": str(scratch / "pretty.json"),
            "CURLS_OWN_AGENT": CURLS_OWN_AGENT,
        },
    )


def recorded_calls(scratch: Path) -> list[list[str]]:
    """What `curl` was invoked with, one list of words per call."""
    calls: list[list[str]] = []
    for line in (scratch / "argv").read_text().splitlines():
        if line == "--CALL--":
            calls.append([])
        elif calls:
            calls[-1].append(line)
    return calls


# The API the Jobs' own preamble binds `$api` to. `url_of` anchors on it rather
# than on `http`, which a future `--proxy` or `--referer` VALUE would also satisfy.
THE_API = "https://kubernetes.default.svc"


def url_of(words: list[str]) -> str:
    """The URL a recorded call requested: the one word that is the API's own."""
    urls = [word for word in words if word.startswith(THE_API)]
    assert len(urls) == 1, f"expected one {THE_API} word in {words}, found {urls}"
    return urls[0]


def agent_of(words: list[str]) -> str | None:
    for index, word in enumerate(words[:-1]):
        if word in ("--user-agent", "-A"):
            return words[index + 1]
        if word in ("--header", "-H") and words[index + 1].lower().startswith("user-agent:"):
            return words[index + 1].split(":", 1)[1].strip()
    return None


# ── THE REASON: THE MATCHER CANNOT READ A PRETTY BODY, AND NEVER WILL ────────


def matcher_shape_failures(name: str, script: str, tmp_path: Path) -> list[str]:
    """The lifted matcher over the same object in both renderings. PURE of the fix.

    THIS DOES NOT MOVE WHEN THE FIX LANDS, and that is what it is for. It states the
    standing fact the fix rests on: the matcher reads compact JSON and refuses the
    pretty rendering of the very same object. A future reader tempted to drop
    `pretty=false` because "the agent handles it" meets this case first.
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    failures = []
    for label, call, body in healthy_cases(name, script):
        harness = tmp_path / f"matcher-{label.replace('/', '-')}.sh"
        harness.write_text(matcher_only_harness(script, call))
        for shape, render_body, must_accept in (
            ("compact", compact(body), True),
            ("pretty", pretty(body), False),
        ):
            path = tmp_path / f"body-{label.replace('/', '-')}-{shape}.json"
            path.write_text(render_body)
            accepted = matcher_verdict(harness, path) == 0
            if accepted == must_accept:
                continue
            if must_accept:
                failures.append(
                    f"{label}: the rendered matcher REFUSES the compact body its own "
                    f"`await` asks for, so this gate is reading the wrong condition "
                    f"and proves nothing about the pretty one"
                )
            else:
                failures.append(
                    f"{label}: the rendered matcher ACCEPTS the PRETTY rendering of "
                    f"that body. It is a line matcher over a body split on `}}{{`, and "
                    f"a pretty body puts a space after every `:` and `type` and "
                    f"`status` on separate lines — if it accepts one, this gate has "
                    f"stopped describing the matcher that ships"
                )
    return failures


def test_the_matcher_reads_compact_json_and_refuses_the_pretty_rendering(tmp_path):
    """Why `request()` has to guarantee compact, stated as a property of the matcher."""
    documents = adopter_render()
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += matcher_shape_failures(name, script, tmp_path / name)
    assert failures == [], "\n".join(failures)


# ── THE END TO END: THE PROBE'S OWN REQUEST PATH AGAINST THE API SERVER'S RULE ─


def probe_reading_failures(name: str, script: str, tmp_path: Path) -> list[str]:
    """Does the probe, making its own request, read a healthy cluster as healthy?

    THE FAILING CASE THIS SUITE WAS MISSING. `request()` and `condition_matches()`
    are lifted TOGETHER and run against a `curl` that pretty-prints by the API
    server's rule, so the verdict answers the question the Job answers: with
    cert-manager having written `Ready=True`, does the preflight pass?
    """
    failures = []
    for label, call, body in healthy_cases(name, script):
        scratch = tmp_path / label.replace("/", "-")
        harness = scratch / "probe.sh"
        scratch.mkdir(parents=True, exist_ok=True)
        harness.write_text(
            request_harness(
                script,
                "\n".join(
                    [
                        f'request GET "{PATH_WITHOUT_A_QUERY}" ""',
                        '[ "$STATUS" = "200" ] || exit 2',
                        call,
                    ]
                ),
            )
        )
        result = run_harness(harness, scratch, body)
        if result.returncode == 0:
            continue
        if result.returncode == 2:
            failures.append(f"{label}: the harness never got a 200 from the fake API server")
            continue
        calls = recorded_calls(scratch)
        requested = url_of(calls[-1]) if calls else "<no request was made>"
        failures.append(
            f"{label}: the probe REFUSES a healthy cluster. Its own `request()` "
            f"asked for {requested}, the API server pretty-printed the answer "
            f"because of it, and the matcher could not read a condition that IS "
            f"present. This is the preflight failing at its bound reporting that an "
            f"operator which answered in about one second is not running. "
            f"stderr: {result.stderr.strip()!r}"
        )
    return failures


def test_each_probe_reads_a_healthy_cluster_as_healthy(tmp_path):
    """R1 of this section: the defect itself, through the shell that ships."""
    documents = adopter_render()
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += probe_reading_failures(name, script, tmp_path / name)
    assert failures == [], "\n".join(failures)


# ── THE ARGV: THE FOUR PROPERTIES THE FIX RESTS ON ───────────────────────────


def argv_failures(name: str, script: str, tmp_path: Path) -> list[str]:
    """Every property of what `curl` was actually called with. PURE of the template text.

    FOUR PROPERTIES, EACH WITH ITS OWN WAY OF BEING WRONG WHILE A TEMPLATE GREP
    PASSES:

      THE AGENT      must not begin with `curl` and must not contain `mozilla`.
                     Asserted as a property, never against a literal: the API
                     server reads both, and `curl-platform-preflight` satisfies any
                     grep for the chart's own new string and is still pretty-
                     printed.
      THE PARAMETER  `pretty=false` on EVERY request, both branches. Covering only
                     the POST leaves every GET pretty, and every condition the
                     probes read comes back on a GET.
      THE JOIN       `?dryRun=All&pretty=false`, never `?dryRun=All?pretty=false`.
                     `case "$path" in *?*)` with the escape dropped sends every
                     path down the `&` branch instead, and requests
                     `/apis/…&pretty=false`.
      IDEMPOTENCE    two successive calls with one path request byte-identical
                     URLs. POSIX `sh` has no locals and `await` re-calls `request`
                     with the same `path` on every poll, so a fix that appends to
                     `path` grows the query by one `&pretty=false` per second.
    """
    scratch = tmp_path / name
    harness = scratch / "argv.sh"
    scratch.mkdir(parents=True, exist_ok=True)
    harness.write_text(
        request_harness(
            script,
            "\n".join(
                [
                    # `remove()` DELETEs before anything is created and then GETs
                    # the same path until it answers 404, and `await` GETs it
                    # again on every poll. Driving only the two verbs the probe
                    # reads conditions with would let a join wrong on DELETE pass.
                    f'request DELETE "{PATH_WITHOUT_A_QUERY}" ""',
                    f'request GET "{PATH_WITHOUT_A_QUERY}" ""',
                    f'request GET "{PATH_WITHOUT_A_QUERY}" ""',
                    f'request POST "{PATH_WITH_A_QUERY}" \'{{"kind":"Probe"}}\'',
                ]
            ),
        )
    )
    body = condition_body("Ready", "True", BODY_SENTINEL)
    result = run_harness(harness, scratch, body)
    calls = recorded_calls(scratch)
    if len(calls) != EXPECTED_DRIVEN_REQUESTS:
        return [
            f"{name}: the harness made {len(calls)} requests where "
            f"{EXPECTED_DRIVEN_REQUESTS} were driven, so this gate would examine "
            f"less than it was asked to. stderr: {result.stderr.strip()!r}"
        ]

    failures = []
    delete, first_get, second_get, post = calls
    for label, words in (("DELETE", delete), ("GET", first_get), ("POST", post)):
        agent = agent_of(words)
        if agent is None:
            failures.append(
                f"{name}: the {label} branch sends no `User-Agent`, so `curl` sends "
                f"its own and the API server pretty-prints the answer"
            )
        else:
            if agent.startswith(PRETTY_PRINTING_AGENT_PREFIX):
                failures.append(
                    f"{name}: the {label} branch's agent {agent!r} BEGINS WITH "
                    f"{PRETTY_PRINTING_AGENT_PREFIX!r}, which is exactly what the API "
                    f"server pretty-prints for"
                )
            if PRETTY_PRINTING_AGENT_SUBSTRING in agent.lower():
                failures.append(
                    f"{name}: the {label} branch's agent {agent!r} contains "
                    f"{PRETTY_PRINTING_AGENT_SUBSTRING!r}, the API server's other "
                    f"pretty-print trigger"
                )
        url = url_of(words)
        if "pretty=false" not in url:
            failures.append(
                f"{name}: the {label} branch requested {url}, which carries no "
                f"`pretty=false`. The agent alone is the whole guarantee, and a "
                f"future agent change silently removes it"
            )

    bare_url = url_of(first_get)
    if "?pretty=false" not in bare_url:
        failures.append(
            f"{name}: a path carrying NO query was requested as {bare_url}. A path "
            f"with no query joins its first parameter with `?` — `&pretty=false` on "
            f"a bare path is not a query at all, it is part of the path, and the API "
            f"server pretty-prints the answer exactly as before. This is what "
            f"`case \"$path\" in *?*)` does with the escape dropped, and a template "
            f"grep for `pretty=false` passes it"
        )

    post_url = url_of(post)
    if "?dryRun=All&pretty=false" not in post_url:
        failures.append(
            f"{name}: a path that already carries a query was requested as "
            f"{post_url}. `?dryRun=All&pretty=false` is the only valid join — a "
            f"second `?` makes `dryRun=All?pretty=false` one opaque parameter value "
            f"and the dry run stops being a dry run"
        )

    if url_of(first_get) != url_of(second_get):
        failures.append(
            f"{name}: two successive requests with ONE path asked for "
            f"{url_of(first_get)} then {url_of(second_get)}. `await` polls with the "
            f"same `path` until the bound, so a URL that grows is a query that grows "
            f"once a second"
        )
    return failures


def test_every_request_asks_for_a_response_the_matcher_can_read(tmp_path):
    """The four properties, over both scripts."""
    documents = adopter_render()
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += argv_failures(name, script, tmp_path)
    assert failures == [], "\n".join(failures)


def test_the_fix_covers_both_call_sites_and_this_suite_knows_how_many():
    """THE COUNT, SO DELETING HALF THE FIX REDDENS RATHER THAN QUIETLY PASSING.

    The matcher and the request function are duplicated across two templates. Every
    gate in this section iterates `matching_scripts`, and a gate that iterated ONE
    would pass with the other still broken — which is the shape that made this
    defect survive its own first fix elsewhere.
    """
    scripts = matching_scripts(adopter_render())
    assert sorted(scripts) == ["envoy-gateway-probe", "preflight"], sorted(scripts)


# ── THE CONSTRUCTED RED CASES, ONE PER TEMPLATE ──────────────────────────────
# ONE PER TEMPLATE AND NEVER BOTH AT ONCE. A red case that reverts the fix in both
# files proves only that the gate notices SOMETHING; it is satisfied by a gate
# reading one script. Reverting one at a time is what requires the gate to read
# each.

THE_FIXED_TEMPLATES = {
    "preflight": "preflight.yaml",
    "envoy-gateway-probe": "envoy-gateway-probe.yaml",
}


def chart_without_the_compact_response_guarantee(destination: Path, template_name: str) -> Path:
    """The chart as it stood when the defect was measured, in ONE of the two files."""
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / template_name
    text = job.read_text()

    agent = USER_AGENT_ASSIGNMENT.search(text)
    assert agent, f"{template_name} assigns no USER_AGENT; this red case is testing nothing"
    text = text.replace(agent.group(0) + "\n", "", 1)

    flag = '                    --user-agent "$USER_AGENT" \\\n'
    assert text.count(flag) == 2, (
        f"{template_name} passes `--user-agent` on {text.count(flag)} of its two curl "
        f"branches; this red case is testing nothing"
    )
    text = text.replace(flag, "")

    join = (
        '                case "$path" in\n'
        '                  *\\?*) query="&pretty=false" ;;\n'
        '                  *) query="?pretty=false" ;;\n'
        "                esac\n"
    )
    assert join in text, (
        f"{template_name}'s `pretty=false` join moved; this red case is testing nothing"
    )
    text = text.replace(join, "", 1)
    assert text.count('"$api$path$query")"') == 2, (
        f"{template_name} does not build both its URLs from `$query`; this red case is "
        f"testing nothing"
    )
    text = text.replace('"$api$path$query")"', '"$api$path")"')

    job.write_text(text)
    return copy


def red_case_failures(broken: str, tmp_path: Path) -> list[str]:
    """Every failure the three gates report with the fix reverted in `broken` only."""
    documents = adopter_render(
        chart_without_the_compact_response_guarantee(tmp_path / broken, THE_FIXED_TEMPLATES[broken])
    )
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += probe_reading_failures(name, script, tmp_path / broken / "e2e" / name)
        failures += argv_failures(name, script, tmp_path / broken / "argv")
    return failures


def scripts_reported_broken(failures: list[str]) -> set[str]:
    """Which script each end-to-end refusal named. Its label is `<script>/<await>`."""
    return {
        failure.split("/", 1)[0]
        for failure in failures
        if "REFUSES a healthy cluster" in failure
    }


def test_reverting_the_fix_in_the_preflight_alone_reddens_the_gates(tmp_path):
    """The measured defect, put back in one file. It must be named, and alone."""
    failures = red_case_failures("preflight", tmp_path)
    message = "\n".join(failures)
    assert failures, (
        "the preflight's compact-response guarantee was deleted and every gate passed, "
        "so the Job that failed at its 120-second bound against a cert-manager which "
        "answered in one second would ship again"
    )
    assert scripts_reported_broken(failures) == {"preflight"}, (
        f"reverting the PREFLIGHT ALONE had the end-to-end gate name "
        f"{sorted(scripts_reported_broken(failures))}. Naming more is a gate that is "
        f"not reading the script it reports; naming fewer is a gate that would pass "
        f"with half the fix deleted.\n{message}"
    )


def test_reverting_the_fix_in_the_gateway_probe_alone_reddens_the_gates(tmp_path):
    """The same defect in the other copy — the half a single-file fix leaves alive."""
    failures = red_case_failures("envoy-gateway-probe", tmp_path)
    message = "\n".join(failures)
    assert failures, (
        "the post-install probe's compact-response guarantee was deleted and every "
        "gate passed, so the probe that failed beside an `edge` Gateway reading "
        "`Programmed=True` would ship again"
    )
    assert scripts_reported_broken(failures) == {"envoy-gateway-probe"}, (
        f"reverting the GATEWAY PROBE ALONE had the end-to-end gate name "
        f"{sorted(scripts_reported_broken(failures))}. Naming more is a gate that is "
        f"not reading the script it reports; naming fewer is a gate that would pass "
        f"with half the fix deleted.\n{message}"
    )


def chart_whose_join_glob_is_unescaped(destination: Path) -> Path:
    """The mutation a template grep for `pretty=false` cannot see.

    `*?*` is the shell's glob for "at least one character", so EVERY path takes the
    `&` branch and the probe requests `/apis/…&pretty=false`. The parameter is in
    the template, in the URL, and doing nothing.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    for template_name in THE_FIXED_TEMPLATES.values():
        job = copy / "templates" / template_name
        text = job.read_text()
        escaped = '                  *\\?*) query="&pretty=false" ;;\n'
        assert escaped in text, f"{template_name}'s join moved; this red case is testing nothing"
        job.write_text(text.replace(escaped, '                  *?*) query="&pretty=false" ;;\n', 1))
    return copy


def test_dropping_the_escape_from_the_join_glob_reddens_the_argv_gate(tmp_path):
    """A `pretty=false` that is present, requested, and joined to nothing."""
    documents = adopter_render(chart_whose_join_glob_is_unescaped(tmp_path))
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += argv_failures(name, script, tmp_path / "argv")
    message = "\n".join(failures)
    assert failures, (
        "the escape was dropped from the join glob and the argv gate passed, so a "
        "probe requesting `/apis/...&pretty=false` — one path, no query at all — "
        "would ship with `pretty=false` visible in the template"
    )
    assert "a path carrying NO query was requested as" in message, message


def chart_whose_agent_still_begins_with_curl(destination: Path) -> Path:
    """The agent named for the chart and still triggering the rule.

    NOT AN INVENTED MUTATION. `curl-yadgar-platform` is what a reader who knew the
    image and not the rule would write, and it is why the gate asserts a PROPERTY.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    for template_name in THE_FIXED_TEMPLATES.values():
        job = copy / "templates" / template_name
        text = job.read_text()
        agent = USER_AGENT_ASSIGNMENT.search(text)
        assert agent, f"{template_name} assigns no USER_AGENT; this red case is testing nothing"
        indent = agent.group(0)[: len(agent.group(0)) - len(agent.group(0).lstrip())]
        job.write_text(
            text.replace(agent.group(0), f"{indent}USER_AGENT='curl-yadgar-platform'", 1)
        )
    return copy


def test_an_agent_that_still_begins_with_curl_reddens_the_argv_gate(tmp_path):
    documents = adopter_render(chart_whose_agent_still_begins_with_curl(tmp_path))
    failures = []
    for name, script in matching_scripts(documents).items():
        failures += argv_failures(name, script, tmp_path / "argv")
    message = "\n".join(failures)
    assert failures, (
        "the agent was renamed to one that still begins with `curl` and the argv gate "
        "passed, so the gate is reading the chart's own literal rather than the rule "
        "the API server applies"
    )
    assert "BEGINS WITH 'curl'" in message, message


# ── THE CENSUS, PRINTED AS WELL AS ASSERTED ──────────────────────────────────


def test_the_census_of_what_this_suite_examined(tmp_path, capsys):
    """Every number the gates above assert, gathered in one place and PRINTED.

    PRINTING IS NOT ASSERTING, and this test does not pretend otherwise — every
    number here is asserted by the gate it belongs to, and repeating the assertion
    is what makes this a gate rather than a log line. What printing adds is that a
    reader of a CI log can see WHAT WAS EXAMINED without reproducing the renders,
    which is the half a green tick never shows.
    """
    both = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )

    at_r1 = len(preflight_objects(defaults_render()))
    r2 = adopter_render()
    r3 = adopter_render(CHART, "-f", str(both))
    r2_script = preflight_script(r2)
    r3_script = preflight_script(r3)

    post_script = post_install_probe_script(r2)

    census = {
        "preflight objects at R1": at_r1,
        "post-install probe objects at R1": len(post_install_probe_objects(defaults_render())),
        "probes at R2": len(probe_list(r2_script)),
        "denominator at R2": denominator(r2_script),
        "post-install probes at R2": len(probe_list(post_script)),
        "post-install denominator at R2": denominator(post_script),
        "post-install probe objects at R2": len(post_install_probe_objects(r2)),
        "probes at R3 (keda+mariadb true)": len(probe_list(r3_script)),
        "denominator at R3 (keda+mariadb true)": denominator(r3_script),
        "probe/toggle pairs at R2": EXPECTED_AGREEMENT_PAIRS_AT_R2,
        "default-false probes asserted at R2": len(EXPECTED_DEFAULT_FALSE_PROBES),
        "discriminating explicit-false overrides": EXPECTED_DISCRIMINATING_OVERRIDES,
        "honoured explicit trues": EXPECTED_HONOURED_EXPLICIT_TRUES,
        "refused explicit trues": EXPECTED_REFUSED_EXPLICIT_TRUES,
        "preflight Role rules at R3": len(of_kind(preflight_objects(r3), "Role")[0]["rules"]),
        "post-install probe Role rules at R2": len(
            of_kind(post_install_probe_objects(r2), "Role")[0]["rules"]
        ),
        "request bodies at R3": len(HEREDOC.findall(r3_script)),
        "post-install request bodies at R2": len(HEREDOC.findall(post_script)),
        "scripts carrying the matcher and its request": len(matching_scripts(r2)),
    }
    with capsys.disabled():
        print("\n  preflight census")
        for label, count in census.items():
            print(f"    {label}: {count}")

    assert census == {
        "preflight objects at R1": EXPECTED_PREFLIGHT_OBJECTS_AT_R1,
        "post-install probe objects at R1": EXPECTED_POST_INSTALL_OBJECTS_AT_R1,
        "probes at R2": EXPECTED_PROBES_AT_R2,
        "denominator at R2": EXPECTED_PROBES_AT_R2,
        "post-install probes at R2": EXPECTED_POST_INSTALL_PROBES_AT_R2,
        "post-install denominator at R2": EXPECTED_POST_INSTALL_PROBES_AT_R2,
        "post-install probe objects at R2": EXPECTED_POST_INSTALL_PROBE_OBJECTS_AT_R2,
        "probes at R3 (keda+mariadb true)": EXPECTED_PROBES_AT_R3_BOTH,
        "denominator at R3 (keda+mariadb true)": EXPECTED_PROBES_AT_R3_BOTH,
        "probe/toggle pairs at R2": 2,
        "default-false probes asserted at R2": 4,
        "discriminating explicit-false overrides": 2,
        "honoured explicit trues": 4,
        "refused explicit trues": 2,
        # cert-manager two (its own group, and the named probe Secret), KEDA two
        # (its own group and `apps`), mariadb one.
        "preflight Role rules at R3": 5,
        # `create` on Gateways and on EnvoyProxies, and `get`/`delete` on each,
        # named to the probe's own objects.
        "post-install probe Role rules at R2": 4,
        "request bodies at R3": EXPECTED_REQUEST_BODIES,
        "post-install request bodies at R2": EXPECTED_PROBE_REQUEST_BODIES,
        # Duplicated rather than shared, so a fix in one leaves the class alive in
        # the other. Every gate in the compact-response section iterates both.
        "scripts carrying the matcher and its request": EXPECTED_MATCHING_SCRIPTS,
    }


def test_the_groups_this_file_names_are_the_groups_the_chart_declares():
    """`DECLARED_API_VERSIONS` RESTATED AGAINST THE CHART. An assertion, NOT a derivation.

    THE LITERAL ABOVE STAYS A LITERAL, and that is deliberate rather than an omission
    this case tidies up. A tuple computed from `declared_checks(CHART)` would FOLLOW a
    check deleted from the chart: every render in this file would keep passing over
    one fewer group and this file would stop discriminating at exactly the moment the
    render checks stopped existing. `test_render_checks.py` catches that deletion on
    its own count. So the independent restatement has to survive, and what was missing
    beside it was the comparison.

    WHAT THE COMPARISON BUYS IS A NAMED CAUSE. This constant is spliced into every
    enabled render in this file, and `fail` aborts a whole chart render at the first
    check whose group is absent. So ONE stale entry here does not fail as "this tuple
    is stale" — it fails as dozens of cases across this file, each printing the
    CHART's refusal and naming the chart's operator. The reader meets a symptom that
    names the chart and is caused by a constant in a test file. This case fails first
    and says so.

    It is imported inside the function, following this file's existing precedent, so
    the constant stays readable without a module-level dependency between suites.
    """
    from test_render_checks import declared_checks

    declared = tuple(sorted(declared_checks(CHART)))
    assert DECLARED_API_VERSIONS == declared, (
        f"this file's DECLARED_API_VERSIONS names {DECLARED_API_VERSIONS} and the "
        f"chart declares {declared}. Every enabled render in this file passes the "
        f"first, and `fail` aborts each of them at the first check whose group is "
        f"missing — so a stale entry HERE reddens this whole file with the CHART's "
        f"refusal, naming the chart rather than this constant. Move this tuple to "
        f"match the chart, or restore the check the chart lost"
    )


# ── A REQUEST THAT FAILS IS REPORTED, NEVER READ AS AN ANSWER (ledger 1263) ──
# `curl --write-out '%{http_code}'` PRINTS A STATUS EVEN WHEN IT FAILS, and the two
# failures this section is about come out of that one fact.
#
#   1. `000`, exit 28. No answer within `--max-time`. Under `set -e` the assignment
#      `STATUS="$(curl …)"` carries curl's exit status, so a caller that does not
#      write `|| true` — the mariadb probe's one dry-run POST — ends the script with
#      curl's `(28)` and no `preflight:` line naming anything.
#   2. `200`, exit 28. The headers arrived and the body did not finish. `STATUS`
#      reads `200`, and `$body` holds whatever was written — a partial answer, or
#      the PREVIOUS request's answer where nothing was written at all. An `await`
#      polling a body that matches returns 0 on an answer it never got.
#
# So `request()` turns every curl failure into `STATUS=000`, empties `$body`, and
# returns 0: a caller decides what `000` means, exactly as it decides what a 404
# means. These gates RUN the rendered shell over a scripted API server.
#
# THE HARNESS IS MEANT TO BE EXTENDED (ledger 1264 drives the real probes with it).
# `run_over_fake_api` lifts everything up to the denominator, verbatim, and runs a
# driver over:
#
#   curl()     a fake that records every call (`$SCRATCH/record`: `N METHOD PATH`,
#              and `$SCRATCH/payload.N` for a request body), asks `respond` what to
#              answer, writes the answer to `--output` ONLY when `respond` names one
#              — real curl leaves the file untouched when no byte arrives — then
#              prints the status and returns the exit code.
#   respond()  the DEFAULT answers from the `responses` table, first match wins.
#              A caller replaces it by passing `extra_shell` that redefines it,
#              e.g. to answer a GET with the condition body for the kind POSTed at
#              that path. It runs inside curl's own subshell, so it sets `RESP_*`
#              and nothing it assigns leaks into the probe.
#   date()     a file-backed clock, one second per read, so a bounded loop ends after
#              `timeout_seconds` reads without waiting on the wall clock. A file
#              rather than a variable, because every read is `$(date +%s)`.
#   sleep()    a no-op.

FAKE_API = r"""
date() {
  tick=$(( $(cat "$SCRATCH/clock") + 1 ))
  echo "$tick" >"$SCRATCH/clock"
  echo "$tick"
}
sleep() { :; }

# respond METHOD PATH CALL-NUMBER -> RESP_STATUS RESP_RC RESP_BODY ('-' writes nothing)
respond() {
  RESP_STATUS=404; RESP_RC=0; RESP_BODY=-
  while read -r r_method r_glob r_status r_rc r_body; do
    [ "$r_method" = "$1" ] || [ "$r_method" = "*" ] || continue
    case "$2" in
      $r_glob) RESP_STATUS="$r_status"; RESP_RC="$r_rc"; RESP_BODY="$r_body"; return 0 ;;
    esac
  done <"$SCRATCH/responses"
}

curl() {
  method=GET; out=''; url=''; data=''
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --request|-X) method="$2"; shift 2 ;;
      --output|-o) out="$2"; shift 2 ;;
      --data-binary|-d) data="$2"; shift 2 ;;
      --user-agent|-A|--cacert|--header|-H|--write-out|-w|--max-time|--connect-timeout) shift 2 ;;
      -*) shift ;;
      *) url="$1"; shift ;;
    esac
  done
  path="${url#https://kubernetes.default.svc}"
  path="${path%%\?*}"
  count=$(( $(cat "$SCRATCH/count") + 1 ))
  echo "$count" >"$SCRATCH/count"
  if [ "$data" = "@-" ]; then cat >"$SCRATCH/payload.$count"; fi
  printf '%s %s %s\n' "$count" "$method" "$path" >>"$SCRATCH/record"
  respond "$method" "$path" "$count"
  if [ "$RESP_BODY" != "-" ]; then cat "$RESP_BODY" >"$out"; fi
  printf '%s' "$RESP_STATUS"
  return "$RESP_RC"
}
"""

# The fake clock's epoch. Any value: only differences are read.
FAKE_EPOCH = 1_000_000

# A bounded loop polls about this many times under the fake clock. Small, so a red
# case ends fast; above one, so a loop that polls again after a failure is exercised.
FAKE_TIMEOUT_SECONDS = 3

# A body an EARLIER request left in `$body`, which a failing one must not leave.
STALE = "stale"

# The wording each Job's `000` arms share: the API server gave no answer.
NO_ANSWER = "got no answer within"


def lifted_prefix(script: str) -> str:
    """Everything the rendered Job runs before its denominator, bound to `$SCRATCH`."""
    assert THE_PROBES_OWN_PREFIX_END in script, "the denominator marker moved"
    assert THE_JOBS_SERVICE_ACCOUNT_LINE in script, "the service-account line moved"
    assert THE_JOBS_BODY_LINE in script, "the response-body line moved"
    prefix = script.split(THE_PROBES_OWN_PREFIX_END)[0]
    return prefix.replace(THE_JOBS_SERVICE_ACCOUNT_LINE, 'sa="$SCRATCH/sa"').replace(
        THE_JOBS_BODY_LINE, 'body="$SCRATCH/answer"'
    )


def run_over_fake_api(
    script: str,
    driver: str,
    responses: list[tuple[str, str, str, int, str | None]],
    scratch: Path,
    *,
    stale_body: str | None = None,
    extra_shell: str = "",
    timeout_seconds: int = FAKE_TIMEOUT_SECONDS,
):
    """Run `driver` after the rendered `script`'s own prefix, over the scripted API.

    `responses` rows are (method or `*`, path glob, status, curl exit, body or None);
    None writes nothing to `--output`. `stale_body` is in `$body` before the driver
    runs. Returns (result, calls, payloads): calls as (n, method, path), payloads by n.
    """
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "sa").mkdir(exist_ok=True)
    (scratch / "sa" / "namespace").write_text(RELEASE_NAMESPACE)
    (scratch / "sa" / "token").write_text("a-token-the-fake-never-reads")
    (scratch / "count").write_text("0")
    (scratch / "clock").write_text(str(FAKE_EPOCH))
    (scratch / "record").write_text("")
    rows = []
    for index, (method, glob, status, code, body) in enumerate(responses):
        source = "-"
        if body is not None:
            source = str(scratch / f"response.{index}")
            Path(source).write_text(body)
        rows.append(f"{method} {glob} {status} {code} {source}")
    (scratch / "responses").write_text("\n".join(rows) + "\n")
    if stale_body is not None:
        (scratch / "answer").write_text(stale_body)
    harness = scratch / "harness.sh"
    harness.write_text(
        FAKE_API
        + extra_shell
        + lifted_prefix(script)
        + f"\nTIMEOUT_SECONDS={timeout_seconds}\n"
        + driver
        + "\n"
    )
    binary = shutil.which("sh")
    assert binary, "no POSIX shell is on PATH, and the probe's container runs this under `sh`"
    result = subprocess.run(
        [binary, str(harness)],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": os.environ.get("PATH", ""), "SCRATCH": str(scratch)},
    )
    calls = []
    for line in (scratch / "record").read_text().splitlines():
        number, method, path = line.split(" ", 2)
        calls.append((int(number), method, path))
    payloads = {
        int(path.name.split(".")[1]): path.read_text() for path in scratch.glob("payload.*")
    }
    return result, calls, payloads


def r3_documents(tmp_path: Path) -> list[dict]:
    """R3 with keda and mariadb on: every preflight `await` and the mariadb probe render."""
    both = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    return adopter_render(CHART, "-f", str(both))


# (label, the status curl prints, curl's exit, whether curl writes a body)
FAILED_REQUESTS = (
    ("no answer, exit 28", "000", 28, False),
    ("headers then timeout, exit 28", "200", 28, True),
    ("connection refused, exit 7", "000", 7, False),
)
SERVED = '{"kind":"Served"}'


def request_failure_failures(name: str, script: str, scratch: Path) -> list[str]:
    """`request()` maps every curl failure to `STATUS=000`, an empty `$body`, and 0."""
    failures = []
    examined = 0
    for method, payload in (("GET", '""'), ("POST", "'{\"kind\":\"Probe\"}'")):
        # INSIDE AN `if`, so a non-zero return is RECORDED rather than ending the
        # script under `set -e`; the trap is dropped so the cleanup adds no call.
        driver = (
            f'if request {method} "/apis/probe.invalid/v1/probes" {payload}; then rc=0; '
            "else rc=$?; fi\n"
            'printf \'%s %s\' "$rc" "$STATUS" >"$SCRATCH/outcome"\n'
            "trap - EXIT\n"
        )
        rows = list(FAILED_REQUESTS) + [("answered, exit 0", "200", 0, True)]
        for label, status, code, writes in rows:
            run = scratch / f"{method}-{label.replace(' ', '-').replace(',', '')}"
            result, _, _ = run_over_fake_api(
                script,
                driver,
                [("*", "*", status, code, SERVED if writes else None)],
                run,
                stale_body=STALE,
            )
            examined += 1
            where = f"{name}: {method} {label}"
            if result.returncode != 0 or not (run / "outcome").exists():
                failures.append(
                    f"{where}: the driver did not finish (exit {result.returncode}): "
                    f"{result.stderr.strip()!r}"
                )
                continue
            rc, got = (run / "outcome").read_text().split(" ", 1)
            left = (run / "answer").read_text()
            if code == 0:
                if (rc, got, left) != ("0", status, SERVED):
                    failures.append(
                        f"{where}: an answered request gave rc={rc} STATUS={got} body={left!r}, "
                        f"so this gate's red rows prove nothing"
                    )
                continue
            if rc != "0":
                failures.append(
                    f"{where}: `request()` returned {rc}; it returns 0 and the caller reads STATUS"
                )
            if got != "000":
                failures.append(
                    f"{where}: curl failed and STATUS reads {got!r}, not 000, so a caller "
                    f"reads it as an answer"
                )
            if left != "":
                failures.append(
                    f"{where}: curl failed and `$body` still holds {left!r}, an answer this "
                    f"request never got"
                )
    assert examined == 2 * (len(FAILED_REQUESTS) + 1), f"examined {examined} requests"
    return failures


def test_a_failed_request_reads_as_000_with_an_empty_body(tmp_path):
    failures = []
    for name, script in matching_scripts(r3_documents(tmp_path)).items():
        failures += request_failure_failures(name, script, tmp_path / name)
    assert failures == [], "\n".join(failures)


def await_drivers(name: str, script: str) -> list[tuple[str, str, str]]:
    """(label, an `await` call on a fixed path, a body that satisfies it), per call site.

    THE CONDITION, STATUS, MESSAGE AND OPERATOR ARE THE CALL SITE'S OWN; only the
    path is fixed, because the probe's path is built inside its probe function.
    """
    path = f"/apis/probe.invalid/v1/namespaces/{RELEASE_NAMESPACE}/probes/{PROBE_NAME}"
    if name == "envoy-gateway-probe":
        call = await_call(script)
        return [
            (
                f"{name}/{call.group('condition')}",
                f'await "{path}" {call.group("condition")} {call.group("status")} '
                f'"{call.group("message")}" "{call.group("operator")}"',
                gateway_body("True", ADDRESS_ASSIGNED, "True", LISTENER_TRANSLATED),
            )
        ]
    drivers = []
    for call in PREFLIGHT_AWAIT_CALL.finditer(script):
        status = call.group("status")
        drivers.append(
            (
                f"{name}/{call.group('operator')}",
                f'await "{path}" {call.group("condition")} \'{status}\' {call.group("operator")}',
                compact(
                    condition_body(call.group("condition"), status.split("|")[0], BODY_SENTINEL)
                ),
            )
        )
    assert drivers, f"the rendered {name} script makes no `await` call this gate can read"
    return drivers


def await_failure_failures(name: str, script: str, scratch: Path) -> list[str]:
    """`await` never returns 0 on a poll curl failed, whatever STATUS or body it left."""
    failures = []
    for label, driver, body in await_drivers(name, script):
        for row, status, code, served, stale in (
            ("answered", "200", 0, body, None),
            ("200 then timeout", "200", 28, body, None),
            ("no answer over a stale match", "000", 28, None, body),
        ):
            run = scratch / f"{label.replace('/', '-').replace(' ', '-')}-{row.replace(' ', '-')}"
            result, calls, _ = run_over_fake_api(
                script, driver, [("GET", "*", status, code, served)], run, stale_body=stale
            )
            where = f"{label} ({row}, status {status}, curl exit {code})"
            if code == 0:
                if result.returncode != 0:
                    failures.append(
                        f"{where}: a poll answering the awaited condition did not return 0, "
                        f"so this gate's body or call is wrong and its red rows prove "
                        f"nothing: {result.stderr.strip()!r}"
                    )
                continue
            if result.returncode == 0:
                failures.append(
                    f"{where}: `await` RETURNED 0 on a poll curl failed — the probe reports "
                    f"its operator healthy on an answer it never got"
                )
            elif NO_ANSWER not in result.stderr:
                failures.append(
                    f"{where}: `await` failed without saying the API server gave no "
                    f"answer: {result.stderr.strip()!r}"
                )
            if len(calls) < 2:
                failures.append(
                    f"{where}: `await` polled {len(calls)} time(s); a failed poll is polled again"
                )
    return failures


def test_await_never_passes_on_a_poll_curl_failed(tmp_path):
    failures = []
    for name, script in matching_scripts(r3_documents(tmp_path)).items():
        failures += await_failure_failures(name, script, tmp_path / name)
    assert failures == [], "\n".join(failures)


def mariadb_no_answer_failures(script: str, scratch: Path) -> list[str]:
    """The mariadb probe's one POST failing is named, single-shot, as mariadb-operator's.

    THE STALE BODY IS THE UNREACHABLE-WEBHOOK REFUSAL, so a probe that read it would
    report a dead operator on an answer the POST never got.
    """
    failures = []
    for label, status, code, writes in FAILED_REQUESTS:
        run = scratch / label.replace(" ", "-").replace(",", "")
        result, calls, _ = run_over_fake_api(
            script,
            "probe_mariadb",
            [("POST", "*", status, code, SERVED if writes else None)],
            run,
            stale_body=api_server_body(MARIADB_UNREACHABLE_MESSAGE),
        )
        where = f"mariadb ({label}, status {status}, curl exit {code})"
        named = [
            line
            for line in result.stderr.splitlines()
            if line.startswith("preflight:") and "mariadb-operator" in line and NO_ANSWER in line
        ]
        if result.returncode != 1 or not named:
            failures.append(
                f"{where}: exited {result.returncode} without a `preflight:` line naming "
                f"mariadb-operator and the missing answer: {result.stderr.strip()!r}"
            )
        # THE NO-ANSWER LINE IS THE LAST DIAGNOSIS. An arm that printed it and fell
        # through would let the arms below diagnose an empty body as well.
        lines = result.stderr.splitlines()
        if named:
            after = [
                line
                for line in lines[lines.index(named[0]) + 1 :]
                if line.startswith("preflight:")
            ]
            if after:
                failures.append(
                    f"{where}: another diagnosis follows after the no-answer line: {after}"
                )
        if "CONTROLLER is not running" in result.stderr:
            failures.append(f"{where}: the probe read a stale body as the operator being down")
        if [method for _, method, _ in calls] != ["POST"]:
            failures.append(
                f"{where}: the probe made {calls}; it is one dry-run POST and nothing else"
            )
    return failures


def test_the_mariadb_probe_names_its_operator_when_its_post_gets_no_answer(tmp_path):
    script = preflight_script(r3_documents(tmp_path))
    failures = mariadb_no_answer_failures(script, tmp_path / "run")
    assert failures == [], "\n".join(failures)


# ── THE RED CASES: EACH HALF OF THE FIX, REMOVED FROM ONE TEMPLATE ───────────
# `request()` is DUPLICATED in the two templates, so each mutation is made in ONE
# of them and the gates must name THAT script. The fallback sits on BOTH curl
# branches (with and without a payload), so its removal is asserted to touch two.

CURL_FAILURE_FALLBACK = '"$api$path$query")" || STATUS=000\n'
BODY_TRUNCATION = '                  : >"$body"\n'
MARIADB_NO_ANSWER_ARM = '                if [ "$STATUS" = "000" ]; then\n                  echo "preflight: mariadb-operator could not be probed'


def chart_with_every(destination: Path, template: str, old: str, new: str, count: int) -> Path:
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    path = copy / "templates" / template
    text = path.read_text()
    assert text.count(old) == count, (
        f"{old!r} appears {text.count(old)} times in {template}, not {count}; this red "
        f"case is now testing something else"
    )
    path.write_text(text.replace(old, new))
    return copy


def mutated_scripts(chart: Path, tmp_path: Path) -> dict[str, str]:
    both = overrides(
        tmp_path / "keda-and-mariadb.yaml",
        "preflight:\n  probes:\n    keda: true\n    mariadb: true\n",
    )
    return matching_scripts(adopter_render(chart, "-f", str(both)))


def test_dropping_the_curl_failure_fallback_reddens_the_gates(tmp_path):
    for template, name in ((PREFLIGHT_TEMPLATE, "preflight"), (PROBE_TEMPLATE, "envoy-gateway-probe")):
        case = tmp_path / name
        chart = chart_with_every(
            case, template, CURL_FAILURE_FALLBACK, '"$api$path$query")"\n', count=2
        )
        scripts = mutated_scripts(chart, case)
        request = request_failure_failures(name, scripts[name], case / "request")
        assert any("not 000" in failure for failure in request), "\n".join(request) or name
        waited = await_failure_failures(name, scripts[name], case / "await")
        assert any("RETURNED 0" in failure for failure in waited), "\n".join(waited) or name
        if name == "preflight":
            mariadb = mariadb_no_answer_failures(scripts[name], case / "mariadb")
            assert mariadb, "the fallback was dropped and the mariadb gate passed"


def test_dropping_the_body_truncation_reddens_the_request_gate(tmp_path):
    for template, name in ((PREFLIGHT_TEMPLATE, "preflight"), (PROBE_TEMPLATE, "envoy-gateway-probe")):
        case = tmp_path / name
        chart = chart_with_every(case, template, BODY_TRUNCATION, "                  :\n", count=1)
        failures = request_failure_failures(name, mutated_scripts(chart, case)[name], case / "run")
        assert any("still holds" in failure for failure in failures), "\n".join(failures) or name


def test_dropping_the_mariadb_no_answer_arm_reddens_the_mariadb_gate(tmp_path):
    chart = chart_with_every(
        tmp_path,
        PREFLIGHT_TEMPLATE,
        MARIADB_NO_ANSWER_ARM,
        '                if false; then\n                  echo "preflight: mariadb-operator could not be probed',
        count=1,
    )
    script = mutated_scripts(chart, tmp_path)["preflight"]
    failures = mariadb_no_answer_failures(script, tmp_path / "run")
    assert len(failures) >= len(FAILED_REQUESTS), "\n".join(failures)


# ── A CREATE THAT GOT NO ANSWER MAY STILL HAVE CREATED, SO IT IS CLEANED UP ──
# A POST curl did not finish can have reached the API server and persisted the
# object: the answer is what was lost, not the request. So `create` records the
# path on `000` BEFORE it fails, and the cleanup deletes what may exist. A DELETE
# of an object that was never made answers 404, which the cleanup ignores.

PROBE_OBJECT_PATH = f"/apis/probe.invalid/v1/namespaces/{RELEASE_NAMESPACE}/probes/{PROBE_NAME}"
PROBE_COLLECTION_PATH = f"/apis/probe.invalid/v1/namespaces/{RELEASE_NAMESPACE}/probes"


def create_leak_failures(name: str, script: str, scratch: Path) -> list[str]:
    """`create` whose POST curl did not finish fails AND leaves its path for the cleanup."""
    failures = []
    driver = f"create \"{PROBE_OBJECT_PATH}\" \"{PROBE_COLLECTION_PATH}\" '{{\"kind\":\"Probe\"}}'"
    for row, status, code in (("201 then timeout", "201", 28), ("no answer", "000", 28)):
        run = scratch / row.replace(" ", "-")
        result, calls, _ = run_over_fake_api(
            script,
            driver,
            [("POST", "*", status, code, None), ("DELETE", "*", "200", 0, None)],
            run,
        )
        where = f"{name}: create, POST {row} (status {status}, curl exit {code})"
        if result.returncode == 0:
            failures.append(f"{where}: `create` succeeded on a POST curl did not finish")
            continue
        posts = [index for index, (_, method, _) in enumerate(calls) if method == "POST"]
        if len(posts) != 1:
            failures.append(f"{where}: expected one POST, the probe made {calls}")
            continue
        deleted = [path for _, method, path in calls[posts[0] + 1 :] if method == "DELETE"]
        if PROBE_OBJECT_PATH not in deleted:
            failures.append(
                f"{where}: the cleanup deleted {deleted} and never {PROBE_OBJECT_PATH}, which "
                f"the POST may have created — the object leaks under the probe's fixed name"
            )
    return failures


def test_a_create_that_got_no_answer_is_still_cleaned_up(tmp_path):
    failures = []
    for name, script in matching_scripts(r3_documents(tmp_path)).items():
        failures += create_leak_failures(name, script, tmp_path / name)
    assert failures == [], "\n".join(failures)


CREATE_RECORDS_ON_NO_ANSWER = {
    PREFLIGHT_TEMPLATE: '[ "$STATUS" = "000" ] && CREATED="$CREATED $1"\n',
    PROBE_TEMPLATE: '[ "$STATUS" = "000" ] && CREATED="$1 $CREATED"\n',
}


def test_dropping_the_no_answer_record_from_create_reddens_the_leak_gate(tmp_path):
    for template, name in ((PREFLIGHT_TEMPLATE, "preflight"), (PROBE_TEMPLATE, "envoy-gateway-probe")):
        case = tmp_path / name
        chart = chart_with_every(case, template, CREATE_RECORDS_ON_NO_ANSWER[template], ":\n", count=1)
        failures = create_leak_failures(name, mutated_scripts(chart, case)[name], case / "run")
        assert any("leaks" in failure for failure in failures), "\n".join(failures) or name


MARIADB_NO_ANSWER_RETURN = 'either way." >&2\n                  return 1\n'


def test_a_no_answer_arm_that_falls_through_reddens_the_mariadb_gate(tmp_path):
    """Without its `return 1` the arm prints, then the arms below diagnose an empty body."""
    chart = chart_with_every(
        tmp_path, PREFLIGHT_TEMPLATE, MARIADB_NO_ANSWER_RETURN, 'either way." >&2\n', count=1
    )
    failures = mariadb_no_answer_failures(mutated_scripts(chart, tmp_path)["preflight"], tmp_path / "run")
    assert any("after the no-answer line" in failure for failure in failures), "\n".join(failures)


# ── THE AWAIT GATE, EXECUTED (ledger 1264) ───────────────────────────────────
# `probe_await_failures` READS the probe functions: it finds each `await` line and
# resolves its path to the `create` that names it. Reading is not running, and two
# mutations walked through it with the whole suite green (347 passed at c334393):
#
#   M1  `return 0` on the line before the KEDA `await`. The line is still there to
#       read, so the static gate passes; the probe never waits on anything and
#       reports KEDA healthy on a cluster with no KEDA.
#   M2  `scaledobjects="$deployments"`. The `create` and the `await` still name
#       `$scaledobjects/$PROBE_NAME`, so the static gate resolves the path to the
#       ScaledObject body; at run time that body is POSTed to the Deployments
#       collection, which a real API server refuses, and the `await` is never
#       reached.
#
# So this gate DRIVES each probe function over `run_over_fake_api` with a STATEFUL
# fake API server that refuses what a real one refuses:
#
#   POST    to a collection: 400 when the body's apiVersion or kind is not the
#           collection's, 409 when the name exists, else 201 and the object is
#           stored under `<collection>/<metadata.name>` with the body's kind.
#           The fake curl strips `?dryRun=All`, so mariadb's dry-run is stored as a
#           create; harmless, because mariadb's outcome is skipped here.
#   DELETE  of a stored object: 200 and it is gone. Of anything else: 404.
#   GET     of a stored object: the condition body for ITS KIND (from
#           `KIND_CONDITION_BODIES`, a restatement independent of `PROBE_AWAITS`).
#           Of anything else: 404. A GET row in `responses` overrides the condition
#           body for a stored object only, so the `STATUS=000` row reaches `await`
#           rather than ending in `remove`.
#
# `await` is wrapped: the wrapper records the call number it started at and its
# arguments, then runs the rendered `await` verbatim under another name. What the
# gate asserts about the OBJECT comes from the fake's records: every GET after
# `await` started polls one path, that path was answered 201 to a POST earlier in
# this run, and (apiVersion, kind) is what that POST stored. The condition, status
# and operator are `await`'s own arguments, so this gate proves what `await` is
# CALLED with, not what it checks; the unset-condition row proves it reads them.

# `<apiVersion> <resource>` -> the kind a real API server serves there. The fake
# answers 404 to any collection not listed.
RESOURCE_KINDS = {
    "cert-manager.io/v1 issuers": "Issuer",
    "cert-manager.io/v1 certificates": "Certificate",
    "v1 secrets": "Secret",
    "apps/v1 deployments": "Deployment",
    "keda.sh/v1alpha1 scaledobjects": "ScaledObject",
    "k8s.mariadb.com/v1alpha1 mariadbs": "MariaDB",
    "postgresql.cnpg.io/v1 clusters": "Cluster",
    "gateway.networking.k8s.io/v1 gateways": "Gateway",
    "gateway.envoyproxy.io/v1alpha1 envoyproxies": "EnvoyProxy",
}


def kind_condition_body(api_version: str, kind: str, condition: str, status: str) -> str:
    body = condition_body(condition, status, BODY_SENTINEL)
    return compact({**body, "apiVersion": api_version, "kind": kind})


# WHAT EACH KIND CARRIES ON A HEALTHY CLUSTER, written by the controller that owns
# it. A Deployment is `Available` with no KEDA anywhere, which is why the shipped
# KEDA-on-the-Deployment case passes its probe here and only the tuple catches it.
KIND_CONDITION_BODIES = {
    "Issuer": kind_condition_body("cert-manager.io/v1", "Issuer", "Ready", "True"),
    "Certificate": kind_condition_body("cert-manager.io/v1", "Certificate", "Ready", "True"),
    "Deployment": kind_condition_body("apps/v1", "Deployment", "Available", "True"),
    "ScaledObject": kind_condition_body("keda.sh/v1alpha1", "ScaledObject", "Ready", "True"),
    "Gateway": gateway_body("True", ADDRESS_ASSIGNED, "True", LISTENER_TRANSLATED),
}

FAKE_API_SERVER = r'''
import fnmatch
import json
import sys
from pathlib import Path

scratch = Path(sys.argv[1])
method, path, number = sys.argv[2], sys.argv[3], int(sys.argv[4])
resources = json.loads((scratch / "resources.json").read_text())
conditions = json.loads((scratch / "conditions.json").read_text())
store = scratch / "objects.json"
objects = json.loads(store.read_text()) if store.exists() else {}


def answer(status, body=None, rc=0):
    source = "-"
    if body is not None:
        source = str(scratch / f"served.{number}")
        Path(source).write_text(body)
    print(f"RESP_STATUS={status}; RESP_RC={rc}; RESP_BODY='{source}'")
    sys.exit(0)


def refusal(code, reason, message):
    return json.dumps(
        {"kind": "Status", "apiVersion": "v1", "status": "Failure",
         "message": message, "reason": reason, "code": code},
        separators=(",", ":"),
    )


parts = path.strip("/").split("/")
if parts[:1] == ["api"] and len(parts) in (5, 6):
    group_version, rest = parts[1], parts[2:]
elif parts[:1] == ["apis"] and len(parts) in (6, 7):
    group_version, rest = f"{parts[1]}/{parts[2]}", parts[3:]
else:
    answer(404)
if rest[0] != "namespaces" or f"{group_version} {rest[2]}" not in resources:
    answer(404, refusal(404, "NotFound", f"the server could not find the requested resource ({path})"))
kind = resources[f"{group_version} {rest[2]}"]
name = rest[3] if len(rest) == 4 else None

if method == "POST" and name is None:
    sent = json.loads((scratch / f"payload.{number}").read_text())
    if sent.get("apiVersion") != group_version:
        answer(400, refusal(400, "BadRequest",
            f"the API version in the data ({sent.get('apiVersion')}) does not match "
            f"the expected API version ({group_version})"))
    if sent.get("kind") != kind:
        answer(400, refusal(400, "BadRequest",
            f"the kind in the data ({sent.get('kind')}) does not match the expected kind ({kind})"))
    made = f"{path}/{sent['metadata']['name']}"
    if made in objects:
        answer(409, refusal(409, "AlreadyExists", f"{made} already exists"))
    objects[made] = kind
    store.write_text(json.dumps(objects))
    with (scratch / "created").open("a") as log:
        log.write(json.dumps([number, made, group_version, kind]) + "\n")
    answer(201, json.dumps(sent, separators=(",", ":")))

if name is None or path not in objects:
    answer(404, refusal(404, "NotFound", f"{path} not found"))

if method == "DELETE":
    del objects[path]
    store.write_text(json.dumps(objects))
    answer(200, "{}")

if method == "GET":
    for line in (scratch / "responses").read_text().splitlines():
        row = line.split(" ")
        if len(row) == 5 and row[0] in ("GET", "*") and fnmatch.fnmatchcase(path, row[1]):
            print(f"RESP_STATUS={row[2]}; RESP_RC={row[3]}; RESP_BODY='{row[4]}'")
            sys.exit(0)
    stored = objects[path]
    answer(200, conditions.get(stored, json.dumps(
        {"apiVersion": group_version, "kind": stored, "status": {}}, separators=(",", ":"))))

answer(405, refusal(405, "MethodNotAllowed", f"{method} {path}"))
'''

# The `respond` this gate puts in place of the table-driven default. It runs in
# curl's subshell, as the default does, and only sets `RESP_*`.
STATEFUL_RESPOND = """
respond() {{
  eval "$("{python}" "$SCRATCH/api.py" "$SCRATCH" "$1" "$2" "$3")"
}}
"""

# The wrapper: the call number `await` started at, a tab, its arguments
# tab-separated, then the rendered `await` itself under another name.
AWAIT_WRAPPER = r"""
await() {
  { printf '%s' "$(cat "$SCRATCH/count")"; for a in "$@"; do printf '\t%s' "$a"; done; printf '\n'; } >>"$SCRATCH/awaits"
  real_await "$@"
}
: >"$SCRATCH/awaits"
"""

# The `STATUS=000` row, the first of `FAILED_REQUESTS`: no answer, curl exit 28.
NO_ANSWER_POLL = ("GET", "*", FAILED_REQUESTS[0][1], FAILED_REQUESTS[0][2], None)

# A 200 whose conditions carry each awaited TYPE with no status set, beside a
# condition of another type that IS True. An `await` that ignores its condition's
# type or its status reads this as healthy.
UNSET_BODY = json.dumps(
    {
        "status": {
            "conditions": [
                {"type": "Ready", "status": "Unknown"},
                {"type": "Programmed", "status": "Unknown"},
                {"type": "NotTheOneWaitedFor", "status": "True"},
            ]
        }
    },
    separators=(",", ":"),
)
UNSET_POLL = ("GET", "*", "200", 0, UNSET_BODY)

# With every probe on, the labels whose probe `await`s: cert-manager, keda and
# envoy-gateway. mariadb-operator and prometheus are driven and reach none.
EXPECTED_AWAITS_REACHED = 3


def driven_probe(script: str, function: str, scratch: Path, poll: tuple | None):
    """Run the rendered probe `function` over the stateful fake. Returns the run's records."""
    real = lifted_function(script, "await")
    assert real is not None, "the rendered script defines no `await` to drive"
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "api.py").write_text(FAKE_API_SERVER)
    (scratch / "resources.json").write_text(json.dumps(RESOURCE_KINDS))
    (scratch / "conditions.json").write_text(json.dumps(KIND_CONDITION_BODIES))
    (scratch / "created").write_text("")
    result, calls, _ = run_over_fake_api(
        script,
        real.replace("await() {", "real_await() {", 1) + AWAIT_WRAPPER + function,
        [poll] if poll else [],
        scratch,
        extra_shell=STATEFUL_RESPOND.format(python=sys.executable),
    )
    created = [json.loads(line) for line in (scratch / "created").read_text().splitlines()]
    awaits = []
    if (scratch / "awaits").exists():
        for line in (scratch / "awaits").read_text().splitlines():
            start, *arguments = line.split("\t")
            awaits.append((int(start), arguments))
    return result, calls, created, awaits


def executed_await_failures(
    chart: Path, scratch: Path, poll: tuple | None = None
) -> tuple[list[str], dict[str, int]]:
    """Each label's probe, RUN: whether it reaches `await` on what it POSTed, and on what.

    `poll` is a `responses` row for GETs of stored objects; None serves each kind's
    condition. Returns the failures and the census (labels driven, awaits reached).
    """
    failures = []
    driven = reached = 0
    for job, script in every_probe_on_scripts(chart).items():
        arms = {m.group("label"): m.group("function") for m in PROBE_CASE_ARM.finditer(script)}
        for label in probe_list(script):
            function = arms.get(label)
            if function is None or label not in PROBE_AWAITS:
                failures.append(f"{job}: cannot follow the label {label!r} to a probe function with recorded awaits")
                continue
            expected = PROBE_AWAITS[label]
            if poll is not None and not expected:
                continue
            result, calls, created, awaits = driven_probe(script, function, scratch / job / label, poll)
            driven += 1
            reached += len(awaits)
            where = f"{job}: the label {label!r} ran {function}"
            stderr = result.stderr.strip()
            if expected and not awaits:
                failures.append(
                    f"{where}, which never reached `await` (exit {result.returncode}); a {label} "
                    f"probe awaits {expected}. Its stderr: {stderr!r}"
                )
                continue
            found = []
            ends = [start for start, _ in awaits[1:]] + [max([n for n, _, _ in calls], default=0) + 1]
            for (start, arguments), end in zip(awaits, ends):
                path = arguments[0]
                polls = [p for n, method, p in calls if method == "GET" and start < n < end]
                posted = [entry for entry in created if entry[1] == path and entry[0] <= start]
                if not posted:
                    failures.append(
                        f"{where}, which awaited {path}, which this run did not POST, so the "
                        f"condition it read was not written for this run"
                    )
                    continue
                if not polls or set(polls) != {path}:
                    failures.append(f"{where}, whose `await` on {path} polled {polls}")
                _, _, api_version, kind = posted[-1]
                found.append((api_version, kind, arguments[1], arguments[2], arguments[-1]))
            if found != expected:
                failures.append(f"{where}, which awaited {found}; a {label} probe awaits {expected}")
            if not expected:
                continue
            made = [(api_version, kind) for _, _, api_version, kind in created]
            if made != PROBE_BODY_KINDS[label]:
                failures.append(
                    f"{where}, which created {made}; a {label} probe creates "
                    f"{PROBE_BODY_KINDS[label]}"
                )
            if poll is None and result.returncode != 0:
                failures.append(
                    f"{where}, which exited {result.returncode} over an API serving each "
                    f"kind's healthy condition: {stderr!r}"
                )
            if poll is not None:
                answered = poll[2] != NO_ANSWER_POLL[2]
                if result.returncode == 0:
                    served = "answers whose conditions are all unset" if answered else "polls that got no answer"
                    failures.append(f"{where}: `await` RETURNED 0 on {served}")
                elif not answered and NO_ANSWER not in result.stderr:
                    failures.append(f"{where}: failed without saying the poll got no answer: {stderr!r}")
                polled = [p for n, method, p in calls if method == "GET" and n > awaits[0][0]]
                if len(polled) < 2:
                    failures.append(f"{where}: `await` polled {len(polled)} time(s); a failed poll is polled again")
    if poll is None and driven != EXPECTED_LABELS_FOLLOWED:
        failures.append(
            f"drove {driven} probe labels; with every probe on the two Jobs carry {EXPECTED_LABELS_FOLLOWED}"
        )
    return failures, {"labels driven": driven, "awaits reached": reached}


def test_each_probe_reaches_its_await_on_what_it_posted(tmp_path):
    failures, census = executed_await_failures(CHART, tmp_path)
    assert failures == [], "\n".join(failures)
    assert census == {
        "labels driven": EXPECTED_LABELS_FOLLOWED,
        "awaits reached": EXPECTED_AWAITS_REACHED,
    }, census


def test_each_await_whose_polls_get_no_answer_fails_naming_it(tmp_path):
    """The `STATUS=000` row: every GET of a POSTed object gets no answer, curl exit 28."""
    failures, census = executed_await_failures(CHART, tmp_path, NO_ANSWER_POLL)
    assert failures == [], "\n".join(failures)
    assert census == {
        "labels driven": EXPECTED_AWAITS_REACHED,
        "awaits reached": EXPECTED_AWAITS_REACHED,
    }, census


def test_each_await_reading_unset_conditions_does_not_pass(tmp_path):
    """The unset-condition row: a 200 whose awaited types are all `Unknown`."""
    failures, census = executed_await_failures(CHART, tmp_path, UNSET_POLL)
    assert failures == [], "\n".join(failures)
    assert census == {
        "labels driven": EXPECTED_AWAITS_REACHED,
        "awaits reached": EXPECTED_AWAITS_REACHED,
    }, census


# An `await` that ignores its condition's status, and one that ignores its type.
AWAIT_IGNORING_ITS_STATUS = (
    "preflight.yaml",
    'condition_matches "$kind" "$wanted"; then',
    'condition_matches "$kind" ".*"; then',
)
AWAIT_IGNORING_ITS_TYPE = (
    "preflight.yaml",
    'condition_matches "$kind" "$wanted"; then',
    'condition_matches "[A-Za-z]*" "$wanted"; then',
)


def test_an_await_ignoring_its_condition_reddens_the_unset_row(tmp_path):
    for index, mutation in enumerate((AWAIT_IGNORING_ITS_STATUS, AWAIT_IGNORING_ITS_TYPE)):
        case = tmp_path / f"case-{index}"
        failures, _ = executed_await_failures(mutated_chart(case, *mutation), case / "run", UNSET_POLL)
        message = "\n".join(failures)
        assert "RETURNED 0 on answers whose conditions are all unset" in message, (
            f"{mutation[2]!r} left the unset row green:\n{message}"
        )


# M1 and M2, as (template, old, new) like the three shipped cases above.
RETURN_BEFORE_THE_KEDA_AWAIT = (
    "preflight.yaml",
    '                await "$scaledobjects/$PROBE_NAME" Ready "True|False" KEDA\n',
    '                return 0\n                await "$scaledobjects/$PROBE_NAME" Ready "True|False" KEDA\n',
)
SCALEDOBJECTS_POSTED_TO_THE_DEPLOYMENTS = (
    "preflight.yaml",
    'scaledobjects="/apis/{{ $preflight.keda.apiVersion }}/namespaces/$ns/scaledobjects"',
    'scaledobjects="$deployments"',
)

# (name, mutation, what the executed gate's refusal says). ADR-0645 and ADR-0839:
# a gate change is proved by refusing everything the shipped gate refuses.
AWAIT_GATE_MUTATIONS = (
    (
        "keda awaits its Deployment",
        KEDA_AWAIT_ON_THE_DEPLOYMENT,
        "which awaited [('apps/v1', 'Deployment', 'Available', 'True', 'KEDA')]",
    ),
    (
        "certificate awaits Issuing",
        CERTIFICATE_AWAIT_ON_ISSUING,
        "('cert-manager.io/v1', 'Certificate', 'Issuing', 'True', 'cert-manager')",
    ),
    (
        "gateway awaits edge",
        GATEWAY_AWAIT_ON_EDGE,
        f"awaited /apis/gateway.networking.k8s.io/v1/namespaces/{RELEASE_NAMESPACE}/gateways/edge, "
        "which this run did not POST",
    ),
    (
        "M1 return 0 before the keda await",
        RETURN_BEFORE_THE_KEDA_AWAIT,
        "the label 'keda' ran probe_keda, which never reached `await` (exit 0)",
    ),
    (
        "M2 scaledobjects posted to deployments",
        SCALEDOBJECTS_POSTED_TO_THE_DEPLOYMENTS,
        "the API version in the data (keda.sh/v1alpha1) does not match the expected API version (apps/v1)",
    ),
)


def test_the_executed_await_gate_refuses_every_recorded_mutation(tmp_path, capsys):
    """The sweep: the three shipped cases plus M1 and M2, each refused by name.

    THE COUNTS ARE PRINTED, per ADR-0645: how many labels each run drove, how many
    awaits it reached, and how many refusals each gate gave. The static column is
    printed, not asserted, for M1 and M2: it reads 0 on both, which is the gap this
    gate closes.
    """
    rows = {}
    failures, census = executed_await_failures(CHART, tmp_path / "unmutated")
    rows["unmutated"] = (len(all_probe_await_failures(CHART)), len(failures), census)
    assert failures == [], "\n".join(failures)
    shipped = {KEDA_AWAIT_ON_THE_DEPLOYMENT, CERTIFICATE_AWAIT_ON_ISSUING, GATEWAY_AWAIT_ON_EDGE}
    for index, (name, mutation, refusal) in enumerate(AWAIT_GATE_MUTATIONS):
        case = tmp_path / f"case-{index}"
        chart = mutated_chart(case, *mutation)
        static = all_probe_await_failures(chart)
        executed, census = executed_await_failures(chart, case / "run")
        rows[name] = (len(static), len(executed), census)
        message = "\n".join(executed)
        assert refusal in message, f"{name}: the executed gate did not refuse it by name:\n{message}"
        if mutation in shipped:
            assert static, f"{name}: the static gate stopped refusing a shipped case"
    with capsys.disabled():
        print("\n  await gate sweep (static refusals / executed refusals / labels driven / awaits reached)")
        for name, (static_count, executed_count, census) in rows.items():
            print(
                f"    {name}: {static_count} / {executed_count} / "
                f"{census['labels driven']} / {census['awaits reached']}"
            )
    assert len(rows) == 1 + len(AWAIT_GATE_MUTATIONS) == 6


# ── THE CLOUDNATIVEPG PROBE (yaadgaar 1131) ──────────────────────────────────
#
# THE MARIADB PROBE'S SHAPE, AND ITS GATES ARE RUN RATHER THAN READ. A server-side
# dry run of a `Cluster` with no storage, which CRD schema admits (`spec.storage`
# carries no `required` list, and `spec.instances` defaults to 1) and which
# CloudNativePG's own validating webhook refuses. The probe reads three strings,
# each recorded under `preflight.cnpg` in `chart/values.yaml`, in the same order
# as the mariadb arms: unreachable first, the webhook's refusal second, the
# operator's own validation text third.
#
# ONLY "REJECTED BY THE OPERATOR" IS HEALTHY. Each row below drives the RENDERED
# `probe_cnpg` over the fake API with one answer to its one POST, and names the
# exit and the `preflight:` line it must produce. The bodies are built the way the
# API server builds them (`api_server_body`), so a needle carrying a `"` fails the
# healthy row on its own: the escaping gate the mariadb section needed a separate
# test for is a row here.
#
# THE DENIAL IS A CAPTURE; THE UNREACHABLE MESSAGE IS NOT. `CNPG_DENIAL_MESSAGE` is
# the `message` field of the 422 body a dry-run POST to kind-yadgar returned on
# 2026-12-26 (`kubectl -v=9`), byte for byte. The unreachable one is the API
# server's own wording, read off the source: `mcluster.cnpg.io` is the MUTATING
# webhook, which runs first, so on a cluster with no operator it is the one whose
# failure reaches the probe. Measuring it needs a broken webhook.
CNPG_DENIAL_MESSAGE = (
    'admission webhook "vcluster.cnpg.io" denied the request: '
    'Cluster.postgresql.cnpg.io "preflight-probe" is invalid: spec.storage.size: '
    'Invalid value: "": Size not configured. Please add it, or a storage request '
    "in the pvcTemplate."
)
CNPG_UNREACHABLE_MESSAGE = (
    'Internal error occurred: failed calling webhook "mcluster.cnpg.io": '
    "failed to call webhook: connect: connection refused"
)
# What CRD schema validation answers, which the API server does with no operator
# running. A probe that took any refusal as healthy would pass on this.
CNPG_SCHEMA_MESSAGE = (
    'Cluster.postgresql.cnpg.io "preflight-probe" is invalid: spec.instances: '
    "Invalid value: 0: spec.instances in body should be greater than or equal to 1"
)
# Another admission webhook's refusal: `denied the request`, and not the operator's text.
CNPG_FOREIGN_DENIAL_MESSAGE = (
    'admission webhook "validate.kyverno.svc-fail" denied the request: '
    "resource Cluster/yadgar/preflight-probe was blocked"
)

CNPG_VALUES_KEYS = ("apiVersion", "operatorImage", "deniedBy", "validationMessage", "unreachableWebhook")

# (row, status, curl exit, body or None, exit wanted, a line stderr must carry)
CNPG_ROWS = (
    ("rejected by the operator", "422", 0, api_server_body(CNPG_DENIAL_MESSAGE), 0, None),
    (
        "webhook unreachable",
        "500",
        0,
        api_server_body(CNPG_UNREACHABLE_MESSAGE),
        1,
        "preflight: CloudNativePG configures a webhook on this kind, so its CONTROLLER is not running",
    ),
    (
        "refused by CRD schema",
        "422",
        0,
        api_server_body(CNPG_SCHEMA_MESSAGE),
        1,
        "preflight: the rejection did not come from CloudNativePG's admission webhook.",
    ),
    (
        "refused by another webhook",
        "400",
        0,
        api_server_body(CNPG_FOREIGN_DENIAL_MESSAGE),
        1,
        "preflight: the webhook answered, but not with CloudNativePG's own validation message.",
    ),
    (
        "admitted",
        "201",
        0,
        '{"kind":"Cluster"}',
        1,
        "preflight: CloudNativePG ADMITTED a Cluster with no storage.",
    ),
    (
        "no answer",
        "000",
        28,
        None,
        1,
        "preflight: CloudNativePG could not be probed",
    ),
)


def cnpg_on_documents(tmp_path: Path, chart: Path = CHART) -> list[dict]:
    values = overrides(tmp_path / "cnpg-on.yaml", "preflight:\n  probes:\n    cnpg: true\n")
    return adopter_render(chart, "-f", str(values))


def cnpg_probe_failures(script: str, scratch: Path) -> list[str]:
    """Each CNPG_ROWS answer, driven through the rendered `probe_cnpg`. PURE but for `scratch`."""
    failures = []
    for row, status, code, body, wanted, line in CNPG_ROWS:
        result, calls, _ = run_over_fake_api(
            script,
            "probe_cnpg",
            [("POST", "*", status, code, body)],
            scratch / row.replace(" ", "-"),
            stale_body=api_server_body(CNPG_DENIAL_MESSAGE),
        )
        where = f"cnpg ({row}, status {status}, curl exit {code})"
        if result.returncode != wanted:
            failures.append(
                f"{where}: exited {result.returncode}, wanted {wanted}: {result.stderr.strip()!r}"
            )
        if line is not None and line not in result.stderr:
            failures.append(f"{where}: stderr does not carry {line!r}: {result.stderr.strip()!r}")
        if [(method, path) for _, method, path in calls] != [
            ("POST", f"/apis/postgresql.cnpg.io/v1/namespaces/{RELEASE_NAMESPACE}/clusters")
        ]:
            failures.append(f"{where}: the probe made {calls}; it is one dry-run POST and nothing else")
    return failures


def test_the_cnpg_probe_takes_only_the_operators_own_refusal_as_healthy(tmp_path):
    """R3 with `probes.cnpg` true: six answers, one healthy."""
    script = preflight_script(cnpg_on_documents(tmp_path))
    failures = cnpg_probe_failures(script, tmp_path / "run")
    assert failures == [], "\n".join(failures)


def test_the_cnpg_probe_posts_a_dry_run(tmp_path):
    """`dryRun=All`, so nothing is persisted and no instance pod is ever scheduled."""
    script = preflight_script(cnpg_on_documents(tmp_path))
    text = lifted_function(script, "probe_cnpg")
    assert text is not None, "the rendered script defines no probe_cnpg"
    assert f"/apis/postgresql.cnpg.io/v1/namespaces/$ns/clusters?dryRun=All" in text, text


def test_swapping_the_cnpg_arms_reddens_the_cnpg_gate(tmp_path):
    """The denial arm moved above the unreachable one: a dead operator would be misnamed."""
    copy = tmp_path / "chart"
    shutil.copytree(CHART, copy)
    job = copy / "templates" / "preflight.yaml"
    text = job.read_text()
    unreachable = arm_block(text, "CNPG_UNREACHABLE")
    denied = arm_block(text, "CNPG_DENIED_BY")
    job.write_text(text.replace(unreachable, "\0").replace(denied, unreachable).replace("\0", denied))
    script = preflight_script(cnpg_on_documents(tmp_path / "values", copy))
    message = "\n".join(cnpg_probe_failures(script, tmp_path / "run"))
    assert "webhook unreachable" in message, message


def test_a_cnpg_validation_message_off_the_wire_reddens_the_cnpg_gate(tmp_path):
    """A needle carrying a quote cannot match the JSON-escaped body: the healthy row goes red."""
    copy = tmp_path / "chart"
    shutil.copytree(CHART, copy)
    values = copy / "values.yaml"
    text = values.read_text()
    shipped = "    validationMessage: Size not configured. Please add it, or a storage request in the pvcTemplate.\n"
    assert shipped in text, "the shipped value moved; this red case is now testing nothing"
    values.write_text(
        text.replace(shipped, "    validationMessage: 'Invalid value: \"\": Size not configured'\n")
    )
    script = preflight_script(cnpg_on_documents(tmp_path / "values", copy))
    message = "\n".join(cnpg_probe_failures(script, tmp_path / "run"))
    assert "rejected by the operator" in message, message


def test_the_cnpg_values_record_every_string_the_probe_reads():
    recorded = yaml.safe_load((CHART / "values.yaml").read_text())["preflight"]["cnpg"]
    assert sorted(recorded) == sorted(CNPG_VALUES_KEYS), recorded
    assert recorded["apiVersion"] == "postgresql.cnpg.io/v1"
    # The image `test_cloudnative_pg.py` pins the operator at; one version, two places.
    from test_cloudnative_pg import OPERATOR_IMAGE

    assert recorded["operatorImage"] == OPERATOR_IMAGE


# ── WHO MAY REACH A CNPG INSTANCE POD (yaadgaar 1131) ────────────────────────
#
# THE OPERATOR DIALS EACH INSTANCE POD on two ports, read off the live pod spec of
# `memory-db-pg-1` on kind-yadgar (2026-12-25, CloudNativePG 1.30.2): `status`
# 8000, the instance manager's status endpoint, and `postgresql` 5432. Its
# admission webhook is 9443 on the OPERATOR's pod in `cnpg-system`, which the API
# server dials and no policy in the Cluster's namespace touches.
#
# THIS CHART RENDERS NO CLUSTER, BUT IT RENDERS NETWORKPOLICIES INTO THE NAMESPACE
# THE CLUSTERS LAND IN. A policy here whose `podSelector` matched an instance pod
# would make that pod default-deny for ingress, and the operator would lose it.
# So every policy this chart can render either selects no instance pod, or admits
# `cnpg-system` on both ports. The instance pod's labels are a LITERAL read off the
# same live pod.
CNPG_INSTANCE_LABELS = {
    "app.kubernetes.io/managed-by": "cloudnative-pg",
    "app.kubernetes.io/name": "postgresql",
    "cnpg.io/cluster": "memory-db-pg",
    "cnpg.io/instanceName": "memory-db-pg-1",
    "cnpg.io/instanceRole": "primary",
    "cnpg.io/podRole": "instance",
    "role": "primary",
}
CNPG_OPERATOR_NAMESPACE = "cnpg-system"
CNPG_OPERATOR_PORTS = {8000, 5432}


def selects(selector: dict, labels: dict) -> bool:
    """`matchLabels` and `matchExpressions` over one pod's labels. PURE."""
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expression in selector.get("matchExpressions") or []:
        key, operator, values = expression["key"], expression["operator"], expression.get("values") or []
        if operator == "In" and labels.get(key) not in values:
            return False
        if operator == "NotIn" and labels.get(key) in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def admits_the_operator(policy: dict) -> set[int]:
    """The ports this policy admits from `cnpg-system`. PURE."""
    admitted: set[int] = set()
    for rule in (policy.get("spec") or {}).get("ingress") or []:
        sources = rule.get("from")
        from_operator = not sources or any(
            "namespaceSelector" in source
            and "podSelector" not in source
            and selects(source["namespaceSelector"], {"kubernetes.io/metadata.name": CNPG_OPERATOR_NAMESPACE})
            for source in sources
        )
        if not from_operator:
            continue
        ports = rule.get("ports")
        if not ports:
            return set(CNPG_OPERATOR_PORTS)
        admitted |= {port.get("port") for port in ports}
    return admitted


def cnpg_instance_policy_failures(documents: list[dict]) -> tuple[list[str], int]:
    failures = []
    policies = of_kind(documents, "NetworkPolicy")
    for policy in policies:
        spec = policy.get("spec") or {}
        if "Ingress" not in (spec.get("policyTypes") or ["Ingress"]):
            continue
        if not selects(spec.get("podSelector") or {}, CNPG_INSTANCE_LABELS):
            continue
        missing = CNPG_OPERATOR_PORTS - admits_the_operator(policy)
        if missing:
            failures.append(
                f"NetworkPolicy {name_of(policy)!r} selects a CloudNativePG instance pod and "
                f"does not admit {CNPG_OPERATOR_NAMESPACE} on {sorted(missing)}; the operator "
                f"dials 8000 (status) and 5432 (postgresql) on every instance"
            )
    return failures, len(policies)


def test_no_policy_this_chart_renders_cuts_the_operator_off_an_instance_pod(tmp_path):
    """The adopter render, with the cache and the broker on: every policy this chart has."""
    failures, examined = cnpg_instance_policy_failures(adopter_render())
    assert failures == [], "\n".join(failures)
    # NOT A GATE OVER NOTHING: the adopter values render both shared policies.
    assert examined == 2, f"examined {examined} NetworkPolicies, expected the cache's and the broker's"


def test_an_empty_pod_selector_reddens_the_instance_policy_gate():
    """A namespace-wide default deny is the case the gate exists for."""
    policy = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
    }
    failures, _ = cnpg_instance_policy_failures([policy])
    assert failures and "[5432, 8000]" in failures[0], failures
    policy["spec"]["ingress"] = [
        {
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cnpg-system"}}}],
            "ports": [{"protocol": "TCP", "port": 8000}, {"protocol": "TCP", "port": 5432}],
        }
    ]
    assert cnpg_instance_policy_failures([policy])[0] == []
