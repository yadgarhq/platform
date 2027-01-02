"""THE ADR MODULE'S THREE LEAVES: `adr-db-tls`, `adr-tls` and `adr-client-tls` (yaadgaar #1569).

WHAT THESE LEAVES ARE FOR. `adr` and `adr-db` (`yadgarhq/docs`
`plans/the-adr-module.md`) join the parent chart. `adr-db` serves gRPC to `adr`;
`adr` serves gRPC to `gateway` and dials `adr-db`. Every gRPC hop in the estate
serves TLS and requires a client certificate (ADR-0852), so the pair needs:

  * `adr-db-tls`: `adr-db`'s serving leaf (CN `adr-db`), the Secret the adr-db
    chart's `tls.certSecret` and the adr chart's `adrDb.tls.caSecret` default to;
  * `adr-tls`: `adr`'s serving leaf (CN `adr`), the Secret the adr chart's
    `tls.certSecret` defaults to, and whose `ca.crt` verifies `adr` for `gateway`;
  * `adr-client-tls`: `adr`'s calling leaf (CN `adr-caller`, client auth only),
    presented to `adr-db` (the parent names it in `adr.adrDb.tls.clientCertSecret`).

They take the next three free rungs after the recall leaves, 966h, 972h and
978h, in the order `-db`, server, client, as every module pair before them. The
counts they move are asserted where the ladder, the usages wall and the
identity check already count: `test_ladder.py`, `test_certificate_usages.py`
and `test_leaf_identity_unique.py`.

NO SKIPS (ADR-0650): helm absent is a failure.

Run: python3 -m pytest scripts/tests/test_adr_leaves.py -q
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
    "adr-db-tls": ("adr-db", SERVING, "966h", True),
    "adr-tls": ("adr", SERVING, "972h", True),
    "adr-client-tls": ("adr-caller", CALLING, "978h", False),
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
def test_each_adr_leaf_renders_with_its_name_usages_and_rung(leaf):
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


def test_the_adr_leaves_follow_the_shared_toggle(tmp_path):
    """The red case: the adopter render with `certificates.create` off drops all three."""
    off = tmp_path / "off.yaml"
    off.write_text("certificates:\n  create: false\n")
    names = certificates(render("-f", str(ADOPTER_VALUES), "-f", str(off)))
    assert not set(LEAVES) & set(names), sorted(names)
    assert sorted(names) == ["gateway-tls", "yadgar-internal-ca"], sorted(names)
