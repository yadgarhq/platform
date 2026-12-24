"""THE CLOUDNATIVEPG OPERATOR, A SIXTH OPERATOR DEPENDENCY (ADR-1638, memory P10a).

WHY IT EXISTS. ADR-1638 moves `memory-db` and `wiki-db` to PostgreSQL 17 or later,
run by the CloudNativePG operator next to mariadb-operator. This chart installs
the operator the same way it installs the other five: as an upstream chart
dependency, under the two-path condition
`operators.cloudnativePg.create,operators.create`.

WHY ITS CRDs ARE NOT VENDORED. ADR-0792 permits an extracted CRD only when the
property the estate needs cannot exist at release time. KEDA and mariadb-operator
ship their CRDs with no `helm.sh/resource-policy: keep`, so `platform` vendors
them. CloudNativePG 0.29.2 already annotates all eleven of its CRDs with
`keep`, as cert-manager does with `crds.keep`, so an extraction would have no
subject. The subchart renders its own CRDs, and `cloudnative-pg.crds.create` is
the switch (D80 portability). `test_every_cnpg_crd_is_kept_by_upstream` is the
gate on that premise: it reddens the day upstream drops the annotation, which is
the day vendoring becomes permitted and needed.

WHAT IS PINNED. Chart `cloudnative-pg` 0.29.2 (operator 1.30.2), released
2026-11-17. The digest below is the archive's SHA-256 as the chart repository's
`index.yaml` records it, and `helm dependency build` fetches that archive.

WHAT THIS SUITE DOES NOT PROVE. Every assertion is over `helm template` output.
That the operator starts and serves its webhooks is a run-time verdict, checked
on kind-yadgar after the argocd Application syncs.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml

from test_render_checks import CHART, objects, render

OPERATOR = "cloudnativePg"
DEPENDENCY = "cloudnative-pg"
CHART_VERSION = "0.29.2"
OPERATOR_IMAGE = "ghcr.io/cloudnative-pg/cloudnative-pg:1.30.2"
# SHA-256 of `cloudnative-pg-0.29.2.tgz`, from https://cloudnative-pg.github.io/charts/index.yaml.
ARCHIVE_SHA256 = "9df3f074ecaa8af10277ad155899470618ea9a565d7c7c48187bdc7887655960"

# A LITERAL, read off `templates/crds/crds.yaml` in the pinned archive.
EXPECTED_CRDS = {
    "backups.postgresql.cnpg.io",
    "clusterimagecatalogs.postgresql.cnpg.io",
    "clusters.postgresql.cnpg.io",
    "databaseroles.postgresql.cnpg.io",
    "databases.postgresql.cnpg.io",
    "failoverquorums.postgresql.cnpg.io",
    "imagecatalogs.postgresql.cnpg.io",
    "poolers.postgresql.cnpg.io",
    "publications.postgresql.cnpg.io",
    "scheduledbackups.postgresql.cnpg.io",
    "subscriptions.postgresql.cnpg.io",
}

ONLY_CNPG = ("--set", "operators.create=false", "--set", f"operators.{OPERATOR}.create=true")


def rendered(*arguments: str) -> list[dict]:
    result = render(CHART, *arguments)
    assert result.returncode == 0, result.stderr
    return objects(result.stdout)


def cnpg_objects(documents: list[dict]) -> list[dict]:
    """Objects the subchart renders: its chart label, or a CRD in its API group."""
    return [
        d for d in documents
        if ((d.get("metadata") or {}).get("labels") or {}).get("helm.sh/chart", "").startswith(f"{DEPENDENCY}-")
        or (d.get("kind") == "CustomResourceDefinition" and d["metadata"]["name"].endswith(".postgresql.cnpg.io"))
    ]


def crds(documents: list[dict]) -> dict[str, dict]:
    return {
        d["metadata"]["name"]: d
        for d in documents
        if d.get("kind") == "CustomResourceDefinition" and d["metadata"]["name"].endswith(".postgresql.cnpg.io")
    }


def test_the_chart_defaults_render_no_cnpg_object():
    assert cnpg_objects(rendered()) == []


def test_the_sub_key_alone_installs_the_operator_its_webhooks_and_its_crds():
    documents = rendered(*ONLY_CNPG)
    mine = cnpg_objects(documents)
    kinds = {d["kind"] for d in mine}
    assert {"Deployment", "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"} <= kinds, kinds
    (deployment,) = [d for d in mine if d["kind"] == "Deployment"]
    images = [c["image"] for c in deployment["spec"]["template"]["spec"]["containers"]]
    assert images == [OPERATOR_IMAGE], images
    assert set(crds(documents)) == EXPECTED_CRDS, sorted(crds(documents))


def test_the_register_key_installs_it_and_the_sub_key_false_takes_it_out():
    on = rendered("--set", "operators.create=true", "--set", "operators.argoCd.create=false")
    assert set(crds(on)) == EXPECTED_CRDS
    off = rendered(
        "--set", "operators.create=true", "--set", "operators.argoCd.create=false",
        "--set", f"operators.{OPERATOR}.create=false",
    )
    assert cnpg_objects(off) == []


def test_every_cnpg_crd_is_kept_by_upstream():
    """The premise for NOT vendoring these CRDs (ADR-0792): upstream protects them."""
    for name, crd in crds(rendered(*ONLY_CNPG)).items():
        annotations = crd["metadata"].get("annotations") or {}
        assert annotations.get("helm.sh/resource-policy") == "keep", name


def test_the_crds_come_from_the_subchart_not_from_a_vendored_copy():
    result = render(CHART, *ONLY_CNPG)
    assert result.returncode == 0, result.stderr
    assert "platform/templates/vendored-crds/cnpg" not in result.stdout
    assert f"# Source: platform/charts/{DEPENDENCY}/templates/crds/crds.yaml" in result.stdout


def test_the_crds_switch_off_and_the_operator_stays():
    """`cloudnative-pg.crds.create: false` is the adopter's switch (D80)."""
    documents = rendered(*ONLY_CNPG, "--set", f"{DEPENDENCY}.crds.create=false")
    assert crds(documents) == {}
    assert [d for d in cnpg_objects(documents) if d["kind"] == "Deployment"]


def test_values_yaml_states_the_crds_switch_on():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values[DEPENDENCY] == {"crds": {"create": True}}, values.get(DEPENDENCY)


def test_the_pin_is_exact_and_the_vendored_archive_is_the_recorded_one():
    manifest = yaml.safe_load((CHART / "Chart.yaml").read_text())
    (dependency,) = [d for d in manifest["dependencies"] if d["name"] == DEPENDENCY]
    assert dependency["version"] == CHART_VERSION
    assert dependency["repository"] == "https://cloudnative-pg.github.io/charts"
    lock = yaml.safe_load((CHART / "Chart.lock").read_text())
    (locked,) = [d for d in lock["dependencies"] if d["name"] == DEPENDENCY]
    assert locked["version"] == CHART_VERSION
    archive = CHART / "charts" / f"{DEPENDENCY}-{CHART_VERSION}.tgz"
    assert archive.is_file(), f"{archive} is missing; run `helm dependency build chart` (ADR-0650: no skip)"
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == ARCHIVE_SHA256


def test_the_operator_beside_an_estate_object_is_a_mixed_release():
    result = render(CHART, *ONLY_CNPG, "--set", "internalCA.create=true")
    assert result.returncode != 0, result.stdout[:400]
    assert f"operators.{OPERATOR}.create" in result.stderr, result.stderr


def test_a_non_bool_sub_key_is_refused_by_name(tmp_path: Path):
    values = tmp_path / "values.yaml"
    values.write_text(f'operators:\n  create: false\n  {OPERATOR}:\n    create: "true"\n')
    result = render(CHART, "-f", str(values))
    assert result.returncode != 0, result.stdout[:400]
    assert f"operators.{OPERATOR}.create is a string" in result.stderr, result.stderr
