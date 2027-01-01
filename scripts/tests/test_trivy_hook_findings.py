"""THE TWO UPSTREAM HOOK FINDINGS THE WIDENED TRIVY GATE REPORTS (yaadgaar 530).

Run: python3 -m pytest scripts/tests/ -q

`yadgarhq/actions` `scripts/trivy_gate.py` is widened to scan the `helm.sh/hook`
objects of vendored subcharts. On this chart that adds two HIGH/CRITICAL findings
in upstream templates, and this file pins how each is closed:

  KSV-0118 (Argo CD `redis-secret-init` Job) is closed by a VALUE: the subchart
  exposes `redisSecretInit.securityContext` and ships it empty, so the Job pod has
  no pod-level security context. `values.yaml` sets it.

  KSV-0114 (Envoy Gateway `certgen` ClusterRole) has NO value that narrows it. The
  ClusterRole already limits `update`/`patch` to the one webhook by `resourceNames`;
  the only switch, `gateway-helm.topologyInjector.enabled: false`, removes the
  injector feature rather than narrowing a permission. It is accepted in
  `.trivyignore.yaml` at the exact file, with a reason and an expiry.
"""

from __future__ import annotations

import datetime

import yaml

from test_render_checks import CHART, objects, render

IGNORE_FILE = CHART.parent / ".trivyignore.yaml"
CERTGEN_RBAC = "chart/charts/gateway-helm/templates/certgen-rbac.yaml"


def operators() -> list[dict]:
    result = render(CHART, "--set", "operators.create=true")
    assert result.returncode == 0, result.stderr
    return objects(result.stdout)


def test_the_redis_secret_init_pod_sets_a_pod_level_security_context():
    jobs = [
        d
        for d in operators()
        if d.get("kind") == "Job" and d["metadata"]["name"].endswith("argocd-redis-secret-init")
    ]
    assert len(jobs) == 1
    pod = jobs[0]["spec"]["template"]["spec"]
    assert pod.get("securityContext") == {
        "runAsNonRoot": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    # the container keeps its own hardening
    assert pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True


def test_certgen_rbac_is_accepted_at_its_exact_path_with_a_reason_and_an_expiry():
    entries = yaml.safe_load(IGNORE_FILE.read_text())["misconfigurations"]
    found = [e for e in entries if e["id"] == "KSV-0114" and CERTGEN_RBAC in e["paths"]]
    assert len(found) == 1
    entry = found[0]
    assert entry["paths"] == [CERTGEN_RBAC], "exact file, no glob, no sibling paths"
    assert len(entry["statement"].split()) > 20
    assert isinstance(entry["expired_at"], datetime.date)
    assert entry["expired_at"] > datetime.date.today()


def test_the_accepted_certgen_role_still_limits_its_webhook_write_to_one_name():
    roles = [
        d
        for d in operators()
        if d.get("kind") == "ClusterRole" and d["metadata"]["name"].endswith("-certgen:default")
    ]
    assert len(roles) == 1
    writes = [r for r in roles[0]["rules"] if set(r["verbs"]) & {"update", "patch"}]
    assert writes and all(r.get("resourceNames") for r in writes)
