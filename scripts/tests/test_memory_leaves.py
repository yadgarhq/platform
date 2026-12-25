"""THE MEMORY MODULE'S THREE LEAVES: `memory-db-tls`, `memory-tls` and `memory-client-tls` (memory P8).

WHAT THESE LEAVES ARE FOR. `yadgarhq/docs` `plans/the-memory-module.md` adds two
modules, `memory-db` and its logic tier `memory`, and its P8 joins both to the
parent chart. Every gRPC hop in the estate serves TLS and requires a client
certificate (ADR-0852), so the new hops need what the tag pair has:

  * `memory-db-tls`: `memory-db`'s serving leaf (CN `memory-db`, server auth,
    with the namespace-qualified names), mounted by `memory-db` and read by
    `memory` for its CA (`memory.memoryDb.tls.caSecret`);
  * `memory-tls`: `memory`'s serving leaf (CN `memory`), the same shape,
    mounted by `memory` and read by the gateway for its CA once the gateway
    dials `memory` (M6);
  * `memory-client-tls`: `memory`'s calling leaf (CN `memory-caller`, client
    auth only). `memory` presents the same leaf on both of its dials:
    `memory.memoryDb.tls.clientCertSecret` and `memory.tag.tls.clientCertSecret`.
    `tag` and `memory-db` each check a caller's certificate when their
    `tls.clientAuth` is `required`.

They take the next three free rungs, 822h, 828h and 834h. The counts they move
are asserted where the ladder and the usages wall already count:
`test_ladder.py` and `test_certificate_usages.py`.

NO SKIPS (ADR-0650): helm absent is a failure.

Run: python3 -m pytest scripts/tests/test_memory_leaves.py -q
"""


from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
ADOPTER_VALUES = REPO / "example" / "values.yaml"

DECLARED_API_VERSIONS = ("cert-manager.io/v1", "gateway.envoyproxy.io/v1alpha1", "postgresql.cnpg.io/v1")
API_VERSIONS = tuple(
    part for group in DECLARED_API_VERSIONS for part in ("--api-versions", group)
)

SERVING = ["server auth", "digital signature"]
CALLING = ["client auth", "digital signature"]

# LITERALS: leaf -> (common name, usages, rung, namespace-qualified names?).
LEAVES = {
    "memory-db-tls": ("memory-db", SERVING, "822h", True),
    "memory-tls": ("memory", SERVING, "828h", True),
    "memory-client-tls": ("memory-caller", CALLING, "834h", False),
}


def helm(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    assert binary, (
        "helm is not on PATH. This suite renders the chart, and so does the "
        "`helm lint and render` pre-commit hook — install helm rather than "
        "letting either report a pass it did not earn."
    )
    return subprocess.run([binary, *arguments], capture_output=True, text=True)


def render(*arguments: str) -> list[dict]:
    result = helm(
        "template", "platform", str(CHART), *API_VERSIONS, "--namespace", "yadgar", *arguments
    )
    assert result.returncode == 0, result.stderr
    return [
        document
        for document in yaml.safe_load_all(result.stdout)
        if isinstance(document, dict) and document.get("apiVersion")
    ]


def certificates(documents: list[dict]) -> dict[str, dict]:
    return {
        str(document["metadata"]["name"]): document
        for document in documents
        if document.get("kind") == "Certificate"
    }


@pytest.mark.parametrize("leaf", sorted(LEAVES))
def test_each_memory_leaf_renders_with_its_name_usages_and_rung(leaf):
    common_name, usages, rung, cluster_local = LEAVES[leaf]
    found = certificates(render("-f", str(ADOPTER_VALUES)))
    assert leaf in found, sorted(found)
    specification = found[leaf]["spec"]
    assert specification["secretName"] == leaf, specification
    assert specification["commonName"] == common_name, specification
    assert specification["usages"] == usages, specification["usages"]
    assert specification["renewBefore"] == rung, specification["renewBefore"]
    assert specification.get("isCA") is not True, specification
    if cluster_local:
        assert specification["dnsNames"] == [
            common_name,
            f"{common_name}.yadgar",
            f"{common_name}.yadgar.svc",
            f"{common_name}.yadgar.svc.cluster.local",
        ], specification["dnsNames"]
    else:
        assert specification["dnsNames"] == [common_name], (
            f"a caller's leaf names only its identity: {specification['dnsNames']}"
        )


def test_the_memory_leaves_follow_the_shared_toggle(tmp_path):
    """The red case: the adopter render with `certificates.create` off drops all three."""
    off = tmp_path / "off.yaml"
    off.write_text("certificates:\n  create: false\n")
    names = certificates(render("-f", str(ADOPTER_VALUES), "-f", str(off)))
    assert not set(LEAVES) & set(names), sorted(names)
    assert sorted(names) == ["gateway-tls", "yadgar-internal-ca"], sorted(names)
