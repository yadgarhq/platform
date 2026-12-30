"""THE EMBED MODULE'S CALLING LEAF: `embed-client-tls` (cache CP3, yaadgaar 1402).

WHAT THIS LEAF IS FOR. The estate Valkey is TLS-only with `clientAuth` required, and
`embed`'s D17 cache (`yadgarhq/docs` `plans/the-cache-library.md`, Prerequisites CP3)
dials it. The caller needs its own leaf (CN `embed-caller`, client auth only),
presented to Valkey, and `valkey-ingress` needs a `podSelector` line for `app: embed`.

It takes the rung 918h. The counts it moves are asserted in `test_ladder.py`,
`test_certificate_usages.py` and `test_leaf_identity_unique.py`. The ingress line is
asserted in `test_shared_infrastructure.py` (`EXPECTED_VALKEY_CLIENTS`) and below.

THE LEAF IS OPT-IN (yaadgaar 1433): it renders only under `valkey.callers.embed.create: true`, which the parent sets when `embed` is wired. At the defaults no `embed` workload renders in the parent chart, and a client leaf nobody mounts fails argocd's `test_every_issued_client_leaf_is_mounted_by_its_caller`.

NO SKIPS (ADR-0650): helm absent is a failure.

Run: python3 -m pytest scripts/tests/test_embed_leaves.py -q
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
    "embed-client-tls": ("embed-caller", CALLING, "918h", False),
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


def toggle_on(tmp_path: Path, *callers: str) -> str:
    """A values file turning the named callers' toggles on; returns its path."""
    path = tmp_path / ("on-" + "-".join(callers) + ".yaml")
    path.write_text(
        "valkey:\n  callers:\n" + "".join(f"    {c}:\n      create: true\n" for c in callers)
    )
    return str(path)


@pytest.mark.parametrize("leaf", sorted(LEAVES))
def test_the_embed_leaf_renders_with_its_name_usages_and_rung(leaf, tmp_path):
    common_name, usages, rung, cluster_local = LEAVES[leaf]
    found = certificates(render("-f", str(ADOPTER_VALUES), "-f", toggle_on(tmp_path, "embed")))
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


def test_the_embed_leaf_follows_the_shared_toggle(tmp_path):
    """The red case: the adopter render with `certificates.create` off drops it."""
    off = tmp_path / "off.yaml"
    off.write_text("certificates:\n  create: false\n")
    names = certificates(render("-f", str(ADOPTER_VALUES), "-f", toggle_on(tmp_path, "embed"), "-f", str(off)))
    assert not set(LEAVES) & set(names), sorted(names)
    assert sorted(names) == ["gateway-tls", "yadgar-internal-ca"], sorted(names)


def test_valkey_ingress_admits_embed_by_value_and_follows_the_tls_ports(tmp_path):
    """`app: embed` is the module chart's pod label: asserted by value, ports as gateway's."""
    documents = render("-f", str(ADOPTER_VALUES), "-f", toggle_on(tmp_path, "embed"))
    (policy,) = [
        d for d in documents
        if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "valkey-ingress"
    ]
    apps = [
        peer["podSelector"]["matchLabels"]["app"]
        for rule in policy["spec"]["ingress"]
        for peer in rule["from"]
    ]
    assert "embed" in apps, apps
    for rule in policy["spec"]["ingress"]:
        peers = [p["podSelector"]["matchLabels"]["app"] for p in rule["from"]]
        if "embed" in peers:
            assert "gateway" in peers, "the embed line must share gateway's port list"


def valkey_ingress_apps(documents: list[dict]) -> list[str]:
    (policy,) = [
        d for d in documents
        if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "valkey-ingress"
    ]
    return [
        peer["podSelector"]["matchLabels"]["app"]
        for rule in policy["spec"]["ingress"]
        for peer in rule["from"]
    ]


@pytest.mark.parametrize("values", ["adopter", "estate"])
def test_the_embed_leaf_and_ingress_line_are_absent_by_default(values):
    """THE RENDER-CHECK (yaadgaar 1433): the defaults render no `embed` leaf and no `embed` peer."""
    values_file = ADOPTER_VALUES if values == "adopter" else CHART / "ci" / "estate-values.yaml"
    documents = render("-f", str(values_file))
    assert "embed-client-tls" not in certificates(documents), sorted(certificates(documents))
    assert "embed" not in valkey_ingress_apps(documents), valkey_ingress_apps(documents)


def test_the_embed_toggle_is_independent_of_rank(tmp_path):
    documents = render("-f", str(ADOPTER_VALUES), "-f", toggle_on(tmp_path, "embed"))
    assert "embed-client-tls" in certificates(documents)
    assert "rank-client-tls" not in certificates(documents)
    assert "rank" not in valkey_ingress_apps(documents)
    assert "embed" in valkey_ingress_apps(documents)


@pytest.mark.parametrize("bad", ['"true"', "1", "{}"])
def test_a_non_bool_embed_toggle_is_refused(tmp_path, bad):
    """A quoted `"false"` is truthy to a template: the toggle is a bool or it is refused."""
    path = tmp_path / "bad.yaml"
    path.write_text(f"valkey:\n  callers:\n    embed:\n      create: {bad}\n")
    result = helm(
        "template", "platform", str(CHART), *API_VERSIONS, "--namespace", "yadgar",
        "-f", str(ADOPTER_VALUES), "-f", str(path),
    )
    assert result.returncode != 0, "a non-bool toggle rendered"
    assert "valkey.callers.embed.create" in result.stderr, result.stderr
