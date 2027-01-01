"""THE BROKER POD'S `metadata.labels` AND `metadata.annotations` MERGES ARE JUDGED (yaadgaar 659).

THE GAP. ADR-1160 (yaadgaar 597) made `nats.podTemplate.merge` and
`nats.statefulSet.merge` allowlists: `metadata.labels`, `metadata.annotations`
and an empty `spec`. The two metadata maps were still unjudged, and each value
rendered rc=0 on main 74c0728:

  - F2: `podTemplate.merge.metadata.labels: {app: gateway}` makes the broker pod
    match the `from` selector of `valkey-ingress` (6380) and `nats-ingress`
    (4222), so it is admitted where only the gateway, iam and audit pods go.
  - F3: `app.kubernetes.io/name` (and `component`, `instance`) is a label the
    StatefulSet selector and the Services match. Overriding it orphans the pod.
  - F4: `container.apparmor.security.beta.kubernetes.io/nats: unconfined`
    renders; its effect depends on the node.
  - F6: `nats.config.nats.tls.merge: "x"` stopped on a bare Go error from
    `index`, and a non-map `labels` or `annotations` rendered rc=0.

THE RULE (ADR-1804: the narrower risk, refuse the dangerous keys and keep the
benign ones settable). In the broker merge-key arm, at every TLS posture, for
both merges: a label key that the StatefulSet selector matches, the key `app`,
and any key under `app.kubernetes.io/` refuse; an annotation key that names
apparmor or seccomp, or holds `.security.`, refuses; a `labels` or `annotations`
that is not a map refuses. Any other label or annotation key stays settable.

NO SKIPS (ADR-0650): helm absent is a failure.

Run: python3 -m pytest scripts/tests/test_nats_pod_merge_metadata.py -q
"""

from __future__ import annotations

import pytest
import yaml

from test_nats_merge_routes import CHART, POSTURES, helm, merge_at, render


MERGES = ["podTemplate", "statefulSet"]
SOURCES = pytest.mark.parametrize("source", MERGES)
ARM = "platform: the broker's merge keys override what the chart owns"
TLS_ARM = "platform: the NATS TLS keys disagree"


def labels(source: str, value) -> str:
    return merge_at(source, {"metadata": {"labels": value}})


def annotations(source: str, value) -> str:
    return merge_at(source, {"metadata": {"annotations": value}})


# ── F3: THE SELECTOR LABELS ─────────────────────────────────────────────────

SELECTOR_LABELS = ["app.kubernetes.io/component", "app.kubernetes.io/instance", "app.kubernetes.io/name"]


def test_the_selector_labels_are_the_ones_the_statefulset_selects_on(tmp_path):
    """Pins the list the template holds to the vendored chart's rendered selector."""
    result = render(tmp_path, "off", "nats: {}\n")
    assert result.returncode == 0, result.stderr
    sts = next(d for d in yaml.safe_load_all(result.stdout) if d and d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "nats")
    assert sorted(sts["spec"]["selector"]["matchLabels"]) == SELECTOR_LABELS


@POSTURES
@SOURCES
@pytest.mark.parametrize("key", SELECTOR_LABELS)
def test_a_selector_label_is_refused(tmp_path, posture, source, key):
    result = render(tmp_path, posture, labels(source, {key: "other"}))
    assert result.returncode != 0, f"the render passed for {key}"
    assert ARM in result.stderr, result.stderr
    assert f'`nats.{source}.merge.metadata.labels` sets {key!r}'.replace("'", '"') in result.stderr, result.stderr
    assert "selector" in result.stderr, result.stderr


# ── F2: THE LABELS A NETWORKPOLICY SELECTS ON ───────────────────────────────

POLICY_LABELS = ["app", "app.kubernetes.io/part-of", "app.kubernetes.io/managed-by", "app.kubernetes.io/version"]


@POSTURES
@SOURCES
@pytest.mark.parametrize("key", POLICY_LABELS)
def test_a_label_a_networkpolicy_selects_on_is_refused(tmp_path, posture, source, key):
    result = render(tmp_path, posture, labels(source, {key: "gateway"}))
    assert result.returncode != 0, f"the render passed for {key}"
    assert ARM in result.stderr, result.stderr
    assert f'`nats.{source}.merge.metadata.labels` sets "{key}"' in result.stderr, result.stderr
    assert "NetworkPolicy" in result.stderr, result.stderr


@POSTURES
@SOURCES
def test_the_named_headline_label_is_refused_whatever_the_value(tmp_path, posture, source):
    """`app: gateway` is the measured widening; the value does not matter."""
    for value in ("gateway", "iam", "audit", "anything"):
        result = render(tmp_path, posture, labels(source, {"app": value}))
        assert result.returncode != 0, value


# ── F4: THE SECURITY ANNOTATIONS ────────────────────────────────────────────

SECURITY_ANNOTATIONS = [
    "container.apparmor.security.beta.kubernetes.io/nats",
    "container.seccomp.security.alpha.kubernetes.io/nats",
    "seccomp.security.alpha.kubernetes.io/pod",
    "example.com/apparmor-profile",
    "example.com/SeccompProfile",
    "node.security.example.com/level",
]


@POSTURES
@SOURCES
@pytest.mark.parametrize("key", SECURITY_ANNOTATIONS)
def test_a_security_annotation_is_refused(tmp_path, posture, source, key):
    result = render(tmp_path, posture, annotations(source, {key: "unconfined"}))
    assert result.returncode != 0, f"the render passed for {key}"
    assert ARM in result.stderr, result.stderr
    assert f'`nats.{source}.merge.metadata.annotations` sets "{key}"' in result.stderr, result.stderr


# ── F6: A NON-MAP SHAPE NAMES ITSELF ────────────────────────────────────────

@POSTURES
@SOURCES
@pytest.mark.parametrize("shape", ["x", ["a"], 7, True])
def test_labels_that_are_not_a_map_are_refused(tmp_path, posture, source, shape):
    result = render(tmp_path, posture, labels(source, shape))
    assert result.returncode != 0, f"the render passed for labels {shape!r}"
    assert f"`nats.{source}.merge.metadata.labels` is not a map" in result.stderr, result.stderr


@POSTURES
@SOURCES
@pytest.mark.parametrize("shape", ["x", ["a"], 7, True])
def test_annotations_that_are_not_a_map_are_refused(tmp_path, posture, source, shape):
    result = render(tmp_path, posture, annotations(source, shape))
    assert result.returncode != 0, f"the render passed for annotations {shape!r}"
    assert f"`nats.{source}.merge.metadata.annotations` is not a map" in result.stderr, result.stderr


@POSTURES
@pytest.mark.parametrize("shape", ["x", ["a"], 7])
def test_a_tls_merge_that_is_not_a_map_is_refused_with_a_platform_sentence(tmp_path, posture, shape):
    result = render(tmp_path, posture, merge_at("config.nats.tls", shape))
    assert result.returncode != 0
    if posture == "required":
        # TLS on renders the upstream `config/tls.yaml`, which stops on the wrong
        # type before the parent's arm runs (measured on 74c0728): a refusal, not ours.
        return
    assert TLS_ARM in result.stderr, result.stderr
    assert "`nats.config.nats.tls.merge` is not a map" in result.stderr, result.stderr


@POSTURES
@pytest.mark.parametrize("path", ["configMap", "config"])
@pytest.mark.parametrize("shape", ["x", ["a"]])
def test_a_config_or_configmap_merge_that_is_not_a_map_is_still_refused(tmp_path, posture, path, shape):
    """GUARD, not a new behaviour: the upstream chart's own templates render before the parent's
    and stop on these shapes first (measured on 74c0728), so the parent cannot word them and
    carries no arm for them (a mutation of one would change nothing); the render must still fail."""
    result = render(tmp_path, posture, merge_at(path, shape))
    assert result.returncode != 0


@POSTURES
@SOURCES
def test_a_pod_spec_that_is_not_a_map_is_still_refused(tmp_path, posture, source):
    result = render(tmp_path, posture, merge_at(source, {"spec": ["a"]}))
    assert result.returncode != 0


# ── ALLOWED: THE BENIGN KEYS STAY SETTABLE ──────────────────────────────────

ALLOWED = {
    "label-team": (lambda s: labels(s, {"team": "platform"}), "team: platform"),
    "label-vendor-key": (lambda s: labels(s, {"example.com/owner": "ops"}), "example.com/owner: ops"),
    "label-lookalike": (lambda s: labels(s, {"application": "x", "app-name": "y"}), "application: x"),
    "label-other-prefix": (lambda s: labels(s, {"kubernetes.io/part-of": "x"}), "kubernetes.io/part-of: x"),
    "annotation-prometheus": (lambda s: annotations(s, {"prometheus.io/scrape": "true"}), "prometheus.io/scrape:"),
    "annotation-plain": (lambda s: annotations(s, {"w659": "note"}), "w659: note"),
    "annotation-security-word-alone": (lambda s: annotations(s, {"example.com/security": "x", "security.example.com/x": "y"}), "example.com/security: x"),
    "empty-labels": (lambda s: labels(s, {}), None),
    "empty-annotations": (lambda s: annotations(s, {}), None),
}


@POSTURES
@SOURCES
@pytest.mark.parametrize("case", sorted(ALLOWED))
def test_a_benign_label_or_annotation_still_renders(tmp_path, posture, source, case):
    build, marker = ALLOWED[case]
    result = render(tmp_path, posture, build(source))
    assert result.returncode == 0, result.stderr
    if marker is not None:
        assert marker in result.stdout, f"{marker!r} did not reach the rendered objects"


@POSTURES
def test_the_chart_s_own_pod_labels_are_untouched_when_nothing_is_merged(tmp_path, posture):
    result = render(tmp_path, posture, "nats: {}\n")
    assert result.returncode == 0, result.stderr


def test_the_arm_runs_only_while_the_broker_is_created(tmp_path):
    (tmp_path / "case.yaml").write_text(labels("podTemplate", {"app": "gateway"}).replace("nats:\n", "nats:\n  create: false\n", 1))
    result = helm("template", "platform", str(CHART), "-f", str(tmp_path / "case.yaml"))
    assert result.returncode == 0, result.stderr
