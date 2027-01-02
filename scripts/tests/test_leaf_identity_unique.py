"""NO TWO LEAVES SHARE AN IDENTITY: commonName ACROSS EVERY CERTIFICATE, dnsNames ACROSS SERVING LEAVES.

WHY (yaadgaar 1294, finding 3 of the review of platform#129). Servers that check a
caller's CN (audit, heat, iam, memory, project, queue, seeder, wiki and their dbs)
admit whoever presents a leaf carrying that CN. Each per-module leaf test pins its
own CN, but nothing compared leaves with each other. Mutation M3 set
`block-client-tls` `commonName` to `gateway-caller`: only `test_block_leaves.py`
went red; `test_ladder.py` and `test_certificate_usages.py` stayed green. A block
leaf with CN `gateway-caller` would then be admitted as the gateway by every server
that admits that CN.

WHAT THIS PINS, over the render of `example/values.yaml`:
  1. every Certificate has a `spec.commonName`, and each is unique across the whole
     render (CA root, internal leaves, edge leaf);
  2. every dnsName a serving leaf (non-CA, `server auth`) carries is unique across
     serving leaves, and the same dnsName never appears twice in one leaf.

MEASURED, not allow-listed: on this chart today no commonName repeats and no
serving dnsName repeats (33 Certificates, 21 serving leaves incl. the edge leaf).
There is no shared SAN to exempt. If one becomes legitimate, it needs a ruling and
an explicit entry here, not a silent loosening.

Tests: `python3 -m pytest scripts/tests/test_leaf_identity_unique.py -q`.
"""

from __future__ import annotations

import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
ADOPTER_VALUES = REPO / "example" / "values.yaml"
# The opt-in Valkey callers ON (yaadgaar 1433): these gates read the whole leaf set.
CALLERS_ON = REPO / "scripts" / "tests" / "fixtures" / "callers-on.yaml"

DECLARED_API_VERSIONS = ("cert-manager.io/v1", "gateway.envoyproxy.io/v1alpha1", "postgresql.cnpg.io/v1")
API_VERSIONS = tuple(
    part for group in DECLARED_API_VERSIONS for part in ("--api-versions", group)
)

SERVER = "server auth"

# MEASURED against `helm template chart -f example/values.yaml -f
# scripts/tests/fixtures/callers-on.yaml`: 42 Certificates, 41 of them leaves: 25
# serving (24 internal plus the edge leaf), 16 client.
# Literals, not derived from the render.
CERTIFICATE_FLOOR = 42
SERVING_LEAF_FLOOR = 25


def render(chart: Path, *arguments: str) -> list[dict]:
    binary = shutil.which("helm")
    # NOT A SKIP (ADR-0650): helm absent is this suite's own failure.
    assert binary, "helm is not on PATH. Install helm rather than report a pass not earned."
    result = subprocess.run(
        [binary, "template", "platform", str(chart), *API_VERSIONS, *arguments],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    return [
        document
        for document in yaml.safe_load_all(result.stdout)
        if isinstance(document, dict) and document.get("apiVersion")
    ]


def certificates(documents: list[dict]) -> list[dict]:
    return [document for document in documents if document.get("kind") == "Certificate"]


def name_of(document: dict) -> str:
    return str((document.get("metadata") or {}).get("name"))


def serving_leaves(documents: list[dict]) -> list[dict]:
    return [
        document
        for document in certificates(documents)
        if not (document.get("spec") or {}).get("isCA")
        and SERVER in ((document.get("spec") or {}).get("usages") or [])
    ]


def common_name_failures(documents: list[dict]) -> list[str]:
    owners: dict[str, list[str]] = defaultdict(list)
    failures = []
    for document in certificates(documents):
        common_name = (document.get("spec") or {}).get("commonName")
        if not common_name:
            failures.append(f"{name_of(document)}: has no spec.commonName")
            continue
        owners[str(common_name)].append(name_of(document))
    for common_name, names in sorted(owners.items()):
        if len(names) > 1:
            failures.append(
                f"commonName `{common_name}` is carried by {len(names)} Certificates "
                f"({', '.join(sorted(names))}); a server that admits this CN admits every holder"
            )
    return failures


def dns_name_failures(documents: list[dict]) -> list[str]:
    owners: dict[str, list[str]] = defaultdict(list)
    for document in serving_leaves(documents):
        for dns_name in (document.get("spec") or {}).get("dnsNames") or []:
            owners[str(dns_name)].append(name_of(document))
    return [
        f"dnsName `{dns_name}` is carried by serving leaves {', '.join(sorted(names))} "
        f"(a repeat within one leaf counts too)"
        for dns_name, names in sorted(owners.items())
        if len(names) > 1
    ]


def leaf(name: str, common_name: str | None, dns_names: list[str], usages: list[str]) -> dict:
    spec: dict = {"secretName": name, "usages": usages, "dnsNames": dns_names}
    if common_name is not None:
        spec["commonName"] = common_name
    return {
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {"name": name},
        "spec": spec,
    }


# ── GREEN: the real render ──────────────────────────────────────────────────────


def test_the_adopter_render_has_unique_common_names_and_unique_serving_dns_names():
    documents = render(CHART, "-f", str(ADOPTER_VALUES), "-f", str(CALLERS_ON))
    found = certificates(documents)
    serving = serving_leaves(documents)
    print(
        f"leaf-identity: inspected {len(found)} Certificate(s), "
        f"{len(serving)} serving leaf(ves)"
    )
    assert len(found) >= CERTIFICATE_FLOOR, (
        f"expected at least {CERTIFICATE_FLOOR} Certificates, found {len(found)}; "
        f"a render that drops leaves must redden rather than pass on less."
    )
    assert len(serving) >= SERVING_LEAF_FLOOR, (
        f"expected at least {SERVING_LEAF_FLOOR} serving leaves, found {len(serving)}"
    )
    failures = common_name_failures(documents) + dns_name_failures(documents)
    assert failures == [], "\n".join(failures)


# ── RED: constructed documents prove each arm can fire ──────────────────────────


def test_a_repeated_common_name_is_refused():
    documents = [
        leaf("gateway-client-tls", "gateway-caller", ["gateway-caller"], ["client auth"]),
        leaf("block-client-tls", "gateway-caller", ["block-caller"], ["client auth"]),
    ]
    failures = common_name_failures(documents)
    assert len(failures) == 1 and "gateway-caller" in failures[0]


def test_a_missing_common_name_is_refused():
    failures = common_name_failures([leaf("x-tls", None, ["x"], ["server auth"])])
    assert failures == ["x-tls: has no spec.commonName"]


def test_a_dns_name_shared_by_two_serving_leaves_is_refused():
    documents = [
        leaf("a-tls", "a", ["a", "shared.svc"], ["server auth"]),
        leaf("b-tls", "b", ["b", "shared.svc"], ["server auth"]),
    ]
    failures = dns_name_failures(documents)
    assert len(failures) == 1 and "shared.svc" in failures[0]


def test_a_client_leaf_dns_name_is_not_judged_as_serving():
    documents = [
        leaf("a-tls", "a", ["a"], ["server auth"]),
        leaf("a-client-tls", "a-caller", ["a"], ["client auth"]),
    ]
    assert dns_name_failures(documents) == []
