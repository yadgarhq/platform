"""THE AUDIT MODULE'S THREE LEAVES: `audit-db-tls`, `audit-tls` and `audit-client-tls` (audit P7).

WHAT THESE LEAVES ARE FOR. `yadgarhq/docs` `plans/the-audit-module.md` adds two
modules, `audit-db` and its logic tier `audit`, and its P7 joins both to the
parent chart (yaadgaar #840). Every gRPC hop in the estate serves TLS and
requires a client certificate (ADR-0852), so the new hops need what the tag,
memory, agent-prompt and block pairs have:

  * `audit-db-tls`: `audit-db`'s serving leaf (CN `audit-db`, server auth, with
    the namespace-qualified names), mounted by `audit-db` (its
    `tls.certSecret`) and read by `audit` for its CA (`auditDb.tls.caSecret`);
  * `audit-tls`: `audit`'s serving leaf (CN `audit`), the same shape, mounted
    by `audit` (its `tls.certSecret`) for `ListAuthEvents`;
  * `audit-client-tls`: `audit`'s calling leaf (CN `audit-caller`, client auth
    only), presented to `audit-db` (`auditDb.tls.clientCertSecret`), whose
    caller gate admits only `audit-caller` (AU4), and to the NATS broker, which
    serves TLS with `verify: true` (AU3).

They take the next three free rungs after the block leaves, 876h, 882h and
888h. The counts they move are asserted where the ladder and the usages wall
already count: `test_ladder.py` and `test_certificate_usages.py`.

NO SKIPS (ADR-0650): helm absent is a failure.

Run: python3 -m pytest scripts/tests/test_audit_leaves.py -q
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
    "audit-db-tls": ("audit-db", SERVING, "876h", True),
    "audit-tls": ("audit", SERVING, "882h", True),
    "audit-client-tls": ("audit-caller", CALLING, "888h", False),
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
def test_each_audit_leaf_renders_with_its_name_usages_and_rung(leaf):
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


def test_the_audit_leaves_follow_the_shared_toggle(tmp_path):
    """The red case: the adopter render with `certificates.create` off drops all three."""
    off = tmp_path / "off.yaml"
    off.write_text("certificates:\n  create: false\n")
    names = certificates(render("-f", str(ADOPTER_VALUES), "-f", str(off)))
    assert not set(LEAVES) & set(names), sorted(names)
    assert sorted(names) == ["gateway-tls", "yadgar-internal-ca"], sorted(names)
