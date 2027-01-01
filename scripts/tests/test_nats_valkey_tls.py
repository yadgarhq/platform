"""NATS AND VALKEY TLS: THE SERVING LEAVES (B-L1), NATS'S CONTRACT (B-N2), VALKEY'S OWN GUARD (B-V2).

THE SERVING LEAVES. `nats-tls` and `valkey-tls` sit in `certificates.leaves` on
the next two free rungs (786h, 792h; ADR-0588).

NATS'S CONTRACT (B-N2, ledger 925, ADR-0852). Two sources describe the broker's
TLS, and the render check makes them agree. The platform-owned switch
`nats.tls.enabled` and mode `nats.tls.clientAuth` ("off" | "required"; NATS has
no optional mode, ADR-0854) are REQUIRED with no default while `nats.create` is
true (ADR-0845) — they exist because the parent always sees the upstream
subchart's own default `false` for `nats.config.nats.tls.enabled`. The upstream
keys do the work: `nats.config.nats.tls.{enabled, secretName: nats-tls}`,
`nats.config.nats.tls.merge.{verify, ca_file}` and, for the transport step only,
`nats.config.merge.allow_non_tls`. `nats.podTemplate.configChecksumAnnotation`
is on, because `allow_non_tls` is not hot-reloadable: every config change is a
pod roll.

VALKEY RENDERS FOR REAL NOW TOO (B-V2): `templates/valkey.yaml` and
`templates/ingress-policies.yaml` own what `valkey.tls.{enabled, clientAuth,
plaintext}` render — see `scripts/tests/test_valkey_server_tls.py`. This file
keeps only valkey's two NEW guards: `valkey.create: true` with no stated
`valkey.tls` posture at all, and `enabled: false` together with
`plaintext: false` (no network listener left). Both B-N2's and B-V2's
contracts lifted the "nothing renders yet" refusal B-L1 opened for their own
server — nothing in this file can trip that refusal any more, for either
server, so it and its `NOT_RENDERED_YET` sentence are gone.

SHAPES ARE REFUSED BY NAME for both, because the schema closes key sets and
nothing else (ADR-0847): a non-map block, a non-bool switch, and a `clientAuth`
that is not a quoted string (YAML reads a bare `off` as false — the B-U5E
convention) or not one of the values its server has. This still applies to
both servers even though both now render: each contract reads `clientAuth` by
exact string, so a wrong type or an unknown mode is just as bad rendered as
not.

EVERY SHAPE AND GUARD REFUSAL IS A BARE RENDER of the chart's own defaults plus
one overlay: every `create` toggle is false there, so no capability check can
fire and the refusal is attributable to these checks alone. The contract cases
render `example/values.yaml` (`nats.create: true`) with the API groups stated.

Run: python3 -m pytest scripts/tests/test_nats_valkey_tls.py -q
"""

from __future__ import annotations

import difflib
from pathlib import Path

import pytest
import yaml

from test_render_checks import ADOPTER_VALUES, CHART, objects, render

API_VERSIONS = (
    "--api-versions",
    "cert-manager.io/v1",
    "--api-versions",
    "gateway.envoyproxy.io/v1alpha1",
)

# VALKEY'S OFF POSTURE, every key stated. `chart/values.yaml` ships exactly
# this as its own default (B-V2), so stating it explicitly changes nothing.
VALKEY_OFF_POSTURE = {
    "valkey": {"tls": {"enabled": False, "clientAuth": "off", "plaintext": True}},
}

# THE NATS POSTURES, ONE PER HOP STEP (plan B-N4.1, B-N4.3, B-N5). `example/values.yaml`
# carries the off posture; each of these is overlaid on it.
NATS_CA_FILE = "/etc/nats-certs/nats/ca.crt"
NATS_TRANSPORT = {  # B-N4.1: TLS on, plaintext clients still accepted
    "nats": {
        "tls": {"enabled": True, "clientAuth": "off"},
        "config": {
            "nats": {"tls": {"enabled": True, "secretName": "nats-tls"}},
            "merge": {"allow_non_tls": True},
        },
    }
}
NATS_TLS_ONLY = {  # B-N4.3: `allow_non_tls` dropped
    "nats": {
        "tls": {"enabled": True, "clientAuth": "off"},
        "config": {"nats": {"tls": {"enabled": True, "secretName": "nats-tls"}}},
    }
}
NATS_VERIFIED = {  # B-N5: every client presents a leaf the internal CA issued
    "nats": {
        "tls": {"enabled": True, "clientAuth": "required"},
        "config": {
            "nats": {
                "tls": {
                    "enabled": True,
                    "secretName": "nats-tls",
                    "merge": {"verify": True, "ca_file": NATS_CA_FILE},
                }
            }
        },
    }
}

# THE ONE SENTENCE the absent-key refusal and the disagreement refusal each open with.
NATS_KEYS_ABSENT = "helm installs the broker and"
NATS_DISAGREE = "platform: the NATS TLS keys disagree:"

# THE TWO SERVING LEAVES, measured against the names the live Services carry
# (`kubectl --context kind-yadgar -n yadgar get svc nats valkey`, 2026-10-08).
SERVING_LEAVES = {"nats-tls": ("nats", "786h"), "valkey-tls": ("valkey", "792h")}


def overlay(destination: Path, body: dict) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / "overlay.yaml"
    path.write_text(yaml.safe_dump(body))
    return path


def refused(tmp_path: Path, body: dict | str) -> str:
    """A BARE render of the defaults plus `body`; asserts a refusal, returns stderr."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "overlay.yaml"
    path.write_text(body if isinstance(body, str) else yaml.safe_dump(body))
    result = render(CHART, "-f", str(path))
    assert result.returncode != 0, f"rendered instead of refusing: {result.stdout[:400]}"
    assert "--api-versions" not in result.stderr, (
        f"a capability check refused, not the TLS checks: {result.stderr}"
    )
    return result.stderr


# ── THE SERVING LEAVES ───────────────────────────────────────────────────────


def test_the_nats_and_valkey_serving_leaves_name_every_service_form():
    """Each leaf: the Service's four names, `server auth` only, its own rung."""
    # THE NAMESPACE IS STATED, because `helm template` otherwise takes it from
    # whatever kubeconfig context the runner has, and the three long forms carry it.
    result = render(CHART, *API_VERSIONS, "--namespace", "yadgar", "-f", str(ADOPTER_VALUES))
    assert result.returncode == 0, result.stderr
    found = {
        document["metadata"]["name"]: document["spec"]
        for document in objects(result.stdout)
        if document["kind"] == "Certificate"
    }
    for name, (service, rung) in SERVING_LEAVES.items():
        assert name in found, f"{name} is not rendered: {sorted(found)}"
        spec = found[name]
        assert spec["secretName"] == name
        assert spec["commonName"] == service
        assert spec["dnsNames"] == [
            service,
            f"{service}.yadgar",
            f"{service}.yadgar.svc",
            f"{service}.yadgar.svc.cluster.local",
        ], spec["dnsNames"]
        assert spec["usages"] == ["server auth", "digital signature"], spec["usages"]
        assert spec["renewBefore"] == rung, spec["renewBefore"]


# ── THE OFF POSTURE CHANGES NOTHING ──────────────────────────────────────────


def test_restating_the_valkey_off_posture_changes_nothing(tmp_path):
    """`example/values.yaml` already states the off posture explicitly — there
    is no chart default to compare it against any more (ADR-0845, ADR-0854:
    `valkey.tls.*` has none, mirroring `nats.tls`). Restating the SAME values
    on top changes nothing."""
    bare = render(CHART, *API_VERSIONS, "-f", str(ADOPTER_VALUES))
    restated = render(
        CHART,
        *API_VERSIONS,
        "-f",
        str(ADOPTER_VALUES),
        "-f",
        str(overlay(tmp_path, VALKEY_OFF_POSTURE)),
    )
    assert bare.returncode == 0, bare.stderr
    assert restated.returncode == 0, restated.stderr
    assert restated.stdout == bare.stdout, "restating the off posture changed the render"


def test_valkey_client_auth_off_is_accepted_without_the_other_keys_while_create_is_false(tmp_path):
    """`valkey.create` stays the gate (mirroring `nats.create`): with it at the
    chart's own default `false`, a stray `clientAuth` with neither `enabled`
    nor `plaintext` stated is still just a validated-when-present key, not a
    posture the absence arm below has any reason to ask about."""
    path = overlay(tmp_path, {"valkey": {"tls": {"clientAuth": "off"}}})
    result = render(CHART, "-f", str(path))
    assert result.returncode == 0, result.stderr


# ── VALUES BOTH CONTRACTS NOW RENDER, ONCE REFUSED AS UNRENDERED ────────────


@pytest.mark.parametrize(
    "valkey_tls",
    [
        {"enabled": True, "clientAuth": "off", "plaintext": True},
        {"enabled": True, "clientAuth": "off", "plaintext": False},
        {"enabled": True, "clientAuth": "optional", "plaintext": True},
        {"enabled": True, "clientAuth": "required", "plaintext": True},
    ],
    ids=["valkey-enabled", "valkey-plaintext-false", "valkey-optional", "valkey-required"],
)
def test_valkey_values_are_no_longer_refused_as_unrendered(tmp_path, valkey_tls):
    """B-V2 LIFTS THE EXPAND REFUSAL FOR VALKEY: nothing names any of these
    as "not rendered yet" in a bare render. ALL THREE KEYS ARE STATED,
    because the absence arm (ADR-0845, ADR-0854) would otherwise refuse
    first for an unrelated reason — that arm is
    `test_valkey_server_tls.py::test_create_true_with_tls_absent_refuses`'s
    job, not this one's; `test_valkey_server_tls.py` owns what each value
    actually renders."""
    path = overlay(tmp_path, {"valkey": {"create": True, "tls": valkey_tls}})
    result = render(CHART, "-f", str(path))
    assert result.returncode == 0, result.stderr


def test_nats_values_are_no_longer_refused_as_unrendered(tmp_path):
    """B-N2 LIFTS THE EXPAND REFUSAL FOR NATS: nothing names it in a bare render."""
    path = overlay(tmp_path, {"nats": {"tls": {"enabled": True, "clientAuth": "required"}}})
    result = render(CHART, "-f", str(path))
    assert result.returncode == 0, result.stderr


# ── SHAPES, REFUSED BY NAME ──────────────────────────────────────────────────


def test_a_bare_off_is_refused_as_not_a_quoted_string(tmp_path):
    """`clientAuth: off` unquoted is YAML false (B-U5E convention, item 1)."""
    stderr = refused(tmp_path, "nats:\n  tls:\n    clientAuth: off\n")
    assert "`nats.tls.clientAuth` must be a quoted string" in stderr, stderr
    assert 'write `clientAuth: "off"`' in stderr, stderr


def test_nats_has_no_optional_mode(tmp_path):
    stderr = refused(tmp_path, {"nats": {"tls": {"clientAuth": "optional"}}})
    assert "`nats.tls.clientAuth` must be `off` or `required`" in stderr, stderr
    assert "NATS has no optional client-certificate mode" in stderr, stderr


def test_an_unknown_valkey_client_auth_is_refused(tmp_path):
    stderr = refused(tmp_path, {"valkey": {"tls": {"clientAuth": "bogus"}}})
    assert "`valkey.tls.clientAuth` must be `off`, `optional` or `required`" in stderr, stderr


@pytest.mark.parametrize(
    ("body", "named"),
    [
        ('nats:\n  tls:\n    enabled: "false"\n', "`nats.tls.enabled` is a string"),
        ('valkey:\n  tls:\n    enabled: "true"\n', "`valkey.tls.enabled` is a string"),
        # helm reads every YAML number as a float64.
        ("valkey:\n  tls:\n    plaintext: 1\n", "`valkey.tls.plaintext` is a float64"),
    ],
    ids=["nats-enabled-string", "valkey-enabled-string", "valkey-plaintext-int"],
)
def test_a_non_bool_switch_is_refused_by_name(tmp_path, body, named):
    stderr = refused(tmp_path, body)
    assert named in stderr, stderr
    assert "rather than true or false" in stderr, stderr


@pytest.mark.parametrize(
    ("body", "named"),
    [
        ("nats:\n  tls: true\n", "`nats.tls` is a bool rather than a mapping"),
        ('valkey:\n  tls: "on"\n', "`valkey.tls` is a string rather than a mapping"),
        ("nats:\n  tls: null\n", "`nats.tls` is a null rather than a mapping"),
    ],
    ids=["nats-bool", "valkey-string", "nats-null"],
)
def test_a_non_map_tls_block_is_refused_by_name(tmp_path, body, named):
    stderr = refused(tmp_path, body)
    assert named in stderr, stderr


# ── NATS: THE CONTRACT (B-N2) ────────────────────────────────────────────────


def adopter_without_nats_tls(destination: Path, *drop: str) -> Path:
    """`example/values.yaml` with the named `nats.tls` keys deleted (all, if none named)."""
    values = yaml.safe_load(ADOPTER_VALUES.read_text())
    tls = values["nats"]["tls"]
    for key in drop or tuple(tls):
        del tls[key]
    if not tls:
        del values["nats"]["tls"]
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / "adopter-without-nats-tls.yaml"
    path.write_text(yaml.safe_dump(values))
    return path


def contract(tmp_path: Path, body: dict | None = None, *extra: str) -> object:
    """`example/values.yaml` plus `body`, with both API groups stated."""
    arguments = [*API_VERSIONS, "--namespace", "yadgar", "-f", str(ADOPTER_VALUES)]
    if body is not None:
        arguments += ["-f", str(overlay(tmp_path, body))]
    return render(CHART, *arguments, *extra)


def contract_refused(tmp_path: Path, body: dict) -> str:
    result = contract(tmp_path, body)
    assert result.returncode != 0, f"rendered instead of refusing: {result.stdout[:400]}"
    assert "--api-versions" not in result.stderr, result.stderr
    assert NATS_DISAGREE in result.stderr, result.stderr
    return result.stderr


def nats_objects(stdout: str) -> dict[str, dict]:
    return {
        f"{document['kind']}/{document['metadata']['name']}": document
        for document in objects(stdout)
        if document["metadata"]["name"].startswith("nats")
    }


def broker_config(stdout: str) -> dict:
    """The nats-server config the upstream chart renders (JSON, which YAML reads)."""
    config_map = nats_objects(stdout)["ConfigMap/nats-config"]
    return yaml.safe_load(config_map["data"]["nats.conf"])


def reloader_args(stdout: str) -> list[str]:
    pod = nats_objects(stdout)["StatefulSet/nats"]["spec"]["template"]["spec"]
    (reloader,) = [c for c in pod["containers"] if c["name"] == "reloader"]
    return reloader["args"]


# THE REQUIRED KEYS (ADR-0845, ADR-0854).


@pytest.mark.parametrize(
    ("drop", "named"),
    [
        ((), "`nats.tls.enabled` and `nats.tls.clientAuth` are absent"),
        (("enabled",), "`nats.tls.enabled` is absent"),
        (("clientAuth",), "`nats.tls.clientAuth` is absent"),
    ],
    ids=["both", "enabled", "clientAuth"],
)
def test_absent_nats_tls_keys_refuse_while_nats_create_is_true(tmp_path, drop, named):
    values = adopter_without_nats_tls(tmp_path, *drop)
    result = render(CHART, *API_VERSIONS, "-f", str(values))
    assert result.returncode != 0, result.stdout[:400]
    assert "--api-versions" not in result.stderr, result.stderr
    assert NATS_KEYS_ABSENT in result.stderr, result.stderr
    # A non-bool `create` installs the broker too, so the sentence must not say "is true" (yaadgaar 592).
    assert "nats.create is true" not in result.stderr, result.stderr
    assert named in result.stderr, result.stderr
    assert "ADR-0845" in result.stderr, result.stderr
    assert 'clientAuth: \\"off\\"' in result.stderr or 'clientAuth: "off"' in result.stderr, (
        result.stderr
    )


def test_absent_nats_tls_keys_render_while_nats_create_is_false():
    """THE OPERATOR APPLICATIONS' POSTURE: `nats.create` false, no `nats.tls` at all."""
    result = render(CHART, "--set", "operators.certManager.create=true")
    assert result.returncode == 0, result.stderr


# THE POSTURES RENDER, AND RENDER WHAT THEY SAY.


def test_the_off_posture_renders_a_plaintext_broker_with_the_checksum_annotation(tmp_path):
    result = contract(tmp_path)
    assert result.returncode == 0, result.stderr
    pod = nats_objects(result.stdout)["StatefulSet/nats"]["spec"]["template"]
    assert "checksum/config" in pod["metadata"]["annotations"], pod["metadata"]
    config = broker_config(result.stdout)
    assert "tls" not in config, config
    assert "allow_non_tls" not in config, config


def test_the_off_posture_differs_from_the_annotation_off_only_by_the_checksum(tmp_path):
    """THE ACCEPTANCE (plan B-N2): at the off posture the checksum annotation is the diff.

    With the annotation off the upstream pod template renders `annotations: null`;
    with it on, that line becomes the one-key map. Nothing else moves.
    """
    with_annotation = contract(tmp_path / "on")
    without = contract(tmp_path / "off", {"nats": {"podTemplate": {"configChecksumAnnotation": False}}})
    assert with_annotation.returncode == 0, with_annotation.stderr
    assert without.returncode == 0, without.stderr
    changed = [
        line
        for line in difflib.unified_diff(
            without.stdout.splitlines(), with_annotation.stdout.splitlines(), lineterm="", n=0
        )
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    ]
    assert changed[0] == "-      annotations: null", changed
    assert changed[1] == "+      annotations:", changed
    assert changed[2].startswith("+        checksum/config: "), changed
    assert len(changed) == 3, changed


def test_the_transport_step_serves_tls_and_accepts_plaintext(tmp_path):
    """B-N4.1: TLS on, `allow_non_tls: true`, `clientAuth: "off"`."""
    result = contract(tmp_path, NATS_TRANSPORT)
    assert result.returncode == 0, result.stderr
    config = broker_config(result.stdout)
    assert config["allow_non_tls"] is True, config
    assert config["tls"]["cert_file"] == "/etc/nats-certs/nats/tls.crt", config["tls"]
    assert "verify" not in config["tls"], config["tls"]
    volumes = nats_objects(result.stdout)["StatefulSet/nats"]["spec"]["template"]["spec"]["volumes"]
    assert {"secretName": "nats-tls"} in [v.get("secret") for v in volumes], volumes


def test_the_tls_only_step_renders(tmp_path):
    """B-N4.3: `allow_non_tls` dropped."""
    result = contract(tmp_path, NATS_TLS_ONLY)
    assert result.returncode == 0, result.stderr
    config = broker_config(result.stdout)
    assert "allow_non_tls" not in config, config
    assert "tls" in config, config


def test_the_verified_step_verifies_against_the_leaf_ca_and_reloads_it(tmp_path):
    """B-N5: `verify` on, `ca_file` the CA cert-manager writes beside the leaf."""
    result = contract(tmp_path, NATS_VERIFIED)
    assert result.returncode == 0, result.stderr
    tls = broker_config(result.stdout)["tls"]
    assert tls["verify"] is True, tls
    assert tls["ca_file"] == NATS_CA_FILE, tls
    args = reloader_args(result.stdout)
    assert ["-config", NATS_CA_FILE] in [args[i : i + 2] for i in range(len(args) - 1)], args


def test_a_custom_tls_dir_moves_the_expected_ca_file(tmp_path):
    body = yaml.safe_load(yaml.safe_dump(NATS_VERIFIED))
    body["nats"]["config"]["nats"]["tls"]["dir"] = "/etc/custom/"
    body["nats"]["config"]["nats"]["tls"]["merge"]["ca_file"] = "/etc/custom/ca.crt"
    result = contract(tmp_path, body)
    assert result.returncode == 0, result.stderr


# THE TWO SOURCES MUST AGREE.


def with_changes(base: dict, *edits: tuple[tuple[str, ...], object]) -> dict:
    """A deep copy of `base` with each `(path, value)` set; value `None` deletes."""
    body = yaml.safe_load(yaml.safe_dump(base))
    for path, value in edits:
        node = body
        for key in path[:-1]:
            node = node.setdefault(key, {})
        if value is None:
            node.pop(path[-1], None)
        else:
            node[path[-1]] = value
    return body


UPSTREAM_TLS = ("nats", "config", "nats", "tls")


@pytest.mark.parametrize(
    ("body", "named"),
    [
        (
            with_changes(NATS_TLS_ONLY, (UPSTREAM_TLS, None)),
            "`nats.tls.enabled` is true and `nats.config.nats.tls.enabled` is false",
        ),
        (
            with_changes(NATS_TLS_ONLY, (("nats", "tls", "enabled"), False)),
            "`nats.tls.enabled` is false and `nats.config.nats.tls.enabled` is true",
        ),
        (
            with_changes(NATS_TLS_ONLY, ((*UPSTREAM_TLS, "secretName"), "nats-other")),
            '`nats.config.nats.tls.secretName` is "nats-other"',
        ),
        (
            with_changes(NATS_TLS_ONLY, ((*UPSTREAM_TLS, "secretName"), None)),
            '`nats.config.nats.tls.secretName` is ""',
        ),
        (
            with_changes(NATS_VERIFIED, ((*UPSTREAM_TLS, "merge", "verify"), None)),
            '`nats.tls.clientAuth` is "required" and `nats.config.nats.tls.merge.verify` is not true',
        ),
        (
            with_changes(NATS_VERIFIED, ((*UPSTREAM_TLS, "merge", "verify"), "true")),
            '`nats.tls.clientAuth` is "required" and `nats.config.nats.tls.merge.verify` is not true',
        ),
        (
            with_changes(
                NATS_VERIFIED,
                ((*UPSTREAM_TLS, "merge", "ca_file"), "/etc/ssl/certs/ca-certificates.crt"),
            ),
            '`nats.config.nats.tls.merge.ca_file` is "/etc/ssl/certs/ca-certificates.crt" '
            'rather than "/etc/nats-certs/nats/ca.crt"',
        ),
        (
            with_changes(NATS_VERIFIED, ((*UPSTREAM_TLS, "merge", "ca_file"), None)),
            '`nats.config.nats.tls.merge.ca_file` is "" rather than "/etc/nats-certs/nats/ca.crt"',
        ),
        (
            with_changes(NATS_VERIFIED, (("nats", "config", "merge", "allow_non_tls"), True)),
            '`nats.tls.clientAuth` is "required" and `nats.config.merge.allow_non_tls` is true',
        ),
        (
            # nats-server reads top-level keys case-insensitively (opts.go
            # v2.14.6:1143 `strings.ToLower(k)`, :1454 `allow_non_tls`).
            with_changes(NATS_VERIFIED, (("nats", "config", "merge", "Allow_Non_TLS"), True)),
            '`nats.tls.clientAuth` is "required" and `nats.config.merge.Allow_Non_TLS` is true',
        ),
        (
            with_changes(
                NATS_TLS_ONLY,
                (("nats", "tls", "clientAuth"), "off"),
                ((*UPSTREAM_TLS, "merge", "verify"), True),
            ),
            '`nats.tls.clientAuth` is "off" and `nats.config.nats.tls.merge.verify` is true',
        ),
        (
            with_changes(
                {"nats": {"tls": {"enabled": False, "clientAuth": "required"}}},
            ),
            '`nats.tls.clientAuth` is "required" and `nats.tls.enabled` is false',
        ),
        (
            with_changes(NATS_TLS_ONLY, (("nats", "tlsCA", "enabled"), True)),
            "`nats.tlsCA.enabled` is true",
        ),
        (
            with_changes(
                NATS_TLS_ONLY,
                (("nats", "config", "patch"), [{"op": "remove", "path": "/tls"}]),
            ),
            "`nats.config.patch` is not the chart's own entry while `nats.tls.enabled` is true",
        ),
        (
            with_changes(
                NATS_TLS_ONLY,
                ((*UPSTREAM_TLS, "patch"), [{"op": "add", "path": "/verify", "value": False}]),
            ),
            "`nats.config.nats.tls.patch` is not empty while `nats.tls.enabled` is true",
        ),
    ],
    ids=[
        "enabled-upstream-absent",
        "upstream-enabled-platform-off",
        "secret-name-other",
        "secret-name-absent",
        "required-verify-absent",
        "required-verify-string",
        "required-ca-file-public-bundle",
        "required-ca-file-absent",
        "required-allow-non-tls",
        "required-allow-non-tls-mixed-case",
        "off-with-verify",
        "required-without-enabled",
        "tls-ca-enabled",
        "config-patch",
        "tls-patch",
    ],
)
def test_a_nats_disagreement_is_refused_by_name(tmp_path, body, named):
    stderr = contract_refused(tmp_path, body)
    assert named in stderr, stderr


# THE LEAF MUST NAME THE HOST THE LIVENESS PROBE DIALS (yaadgaar 592, item 2).
# After #84 the TLS liveness probe fetches `https://nats:8222` with CA verification.
# The serving leaf's `dnsNames` are its `commonName` plus three namespace-qualified
# forms, none of which is the bare host, so a renamed `commonName` is a liveness
# restart loop that no render check saw.
LEAF = ("certificates", "leaves", "nats-tls")


@pytest.mark.parametrize("posture", [NATS_TRANSPORT, NATS_TLS_ONLY, NATS_VERIFIED], ids=["transport", "tls-only", "verified"])
def test_a_leaf_that_does_not_name_the_probe_host_is_refused(tmp_path, posture):
    body = with_changes(posture, ((*LEAF, "commonName"), "broker"))
    stderr = contract_refused(tmp_path, body)
    assert '`certificates.leaves.nats-tls.commonName` is "broker"' in stderr, stderr
    assert "`nats`" in stderr and "https://nats:8222" in stderr, stderr


@pytest.mark.parametrize("value", [None, 7, ""], ids=["null", "int", "empty"])
def test_a_leaf_commonname_that_is_not_nats_is_refused_by_kind(tmp_path, value):
    body = with_changes(NATS_TLS_ONLY)
    # An explicit YAML null: helm deletes the key, which `with_changes(None)` cannot say.
    body.setdefault("certificates", {}).setdefault("leaves", {}).setdefault("nats-tls", {})["commonName"] = value
    result = contract(tmp_path, body)
    assert result.returncode != 0, result.stdout[:400]
    assert "`certificates.leaves.nats-tls.commonName`" in result.stderr, result.stderr


def test_a_deleted_serving_leaf_is_refused_while_tls_is_on(tmp_path):
    body = with_changes(NATS_TLS_ONLY)
    body.setdefault("certificates", {}).setdefault("leaves", {})["nats-tls"] = None  # helm deletes the leaf
    stderr = contract_refused(tmp_path, body)
    assert "`certificates.leaves.nats-tls` is absent" in stderr, stderr


def test_a_renamed_leaf_renders_while_tls_is_off(tmp_path):
    body = {"certificates": {"leaves": {"nats-tls": {"commonName": "broker"}}}}
    result = contract(tmp_path, body)
    assert result.returncode == 0, result.stderr


def test_a_renamed_leaf_renders_while_certificates_are_not_created(tmp_path):
    body = with_changes(NATS_TLS_ONLY, ((*LEAF, "commonName"), "broker"), (("certificates", "create"), False))
    result = contract(tmp_path, body)
    assert "`certificates.leaves.nats-tls" not in result.stderr, result.stderr


def test_the_shipped_leaf_names_the_probe_host(tmp_path):
    result = contract(tmp_path, NATS_TLS_ONLY)
    assert result.returncode == 0, result.stderr


def test_every_nats_disagreement_is_named_in_one_refusal(tmp_path):
    body = with_changes(
        NATS_VERIFIED,
        ((*UPSTREAM_TLS, "secretName"), "wrong"),
        ((*UPSTREAM_TLS, "merge", "verify"), None),
        (("nats", "config", "merge", "allow_non_tls"), True),
    )
    stderr = contract_refused(tmp_path, body)
    for named in (
        '`nats.config.nats.tls.secretName` is "wrong"',
        "`nats.config.nats.tls.merge.verify` is not true",
        "`nats.config.merge.allow_non_tls` is true",
    ):
        assert named in stderr, (named, stderr)


def test_tls_ca_enabled_refuses_at_the_off_posture_too(tmp_path):
    stderr = contract_refused(tmp_path, {"nats": {"tlsCA": {"enabled": True}}})
    assert "`nats.tlsCA.enabled` is true" in stderr, stderr


def test_a_top_level_merge_tls_block_is_refused(tmp_path):
    """REVIEW (platform#39): upstream `nats.loadMergePatch` mergeOverwrites
    `nats.config.merge` over the WHOLE rendered config, so a `tls` block there
    replaces the `nats.config.nats.tls` keys this check read — `verify: false`
    and a public CA would render while the values still say "required"."""
    body = with_changes(
        NATS_VERIFIED,
        (("nats", "config", "merge", "tls"), {"verify": False, "ca_file": "/etc/ssl/certs/ca-certificates.crt"}),
    )
    stderr = contract_refused(tmp_path, body)
    assert (
        "`nats.config.merge.tls` overrides the `nats.config.nats.tls` keys this check reads; "
        "write them under `nats.config.nats.tls.merge`"
    ) in stderr, stderr


def test_a_top_level_merge_tls_block_in_another_case_is_refused(tmp_path):
    """nats-server lowercases every top-level key before its switch (opts.go
    v2.14.6:1143, `case "tls":` at :1386), so `TLS` is the same block as `tls`."""
    body = with_changes(
        NATS_VERIFIED,
        (("nats", "config", "merge", "TLS"), {"verify": False, "ca_file": "/etc/ssl/certs/ca-certificates.crt"}),
    )
    stderr = contract_refused(tmp_path, body)
    assert "`nats.config.merge.TLS` overrides the `nats.config.nats.tls` keys this check reads" in stderr, stderr


@pytest.mark.parametrize(
    "annotation",
    [False, "true", None],
    ids=["false", "string-true", "null"],
)
def test_tls_on_without_the_checksum_annotation_is_refused(tmp_path, annotation):
    """REVIEW (platform#39): `allow_non_tls` is not hot-reloadable, so with TLS on
    the broker must roll on every config change; without the annotation the
    values could say TLS-only while the broker still runs the mixed listener."""
    body = with_changes(NATS_TLS_ONLY, (("nats", "podTemplate", "configChecksumAnnotation"), annotation))
    if annotation is None:
        body["nats"]["podTemplate"] = {"configChecksumAnnotation": None}
    stderr = contract_refused(tmp_path, body)
    assert "`nats.podTemplate.configChecksumAnnotation` is not true while `nats.tls.enabled` is true" in stderr, stderr


def test_tls_off_without_the_checksum_annotation_renders(tmp_path):
    result = contract(tmp_path, {"nats": {"podTemplate": {"configChecksumAnnotation": False}}})
    assert result.returncode == 0, result.stderr


# THE SIDE LISTENERS (yaadgaar 325, ADR-0852). Each upstream listener below has its
# own `enabled` and `tls` and none of them sees `nats.config.nats.tls.merge.verify`,
# so under `clientAuth: "required"` an enabled one is a way past mutual TLS.
# `cluster` (6222, task 1519) and `monitor` (8222) carry the same two keys and are
# NOT in this list on purpose: the monitor asks no client certificate at any
# posture, and the chart serves it over HTTPS whenever TLS is on (yaadgaar 169).
SIDE_LISTENERS = ("websocket", "mqtt", "leafnodes", "gateway")
# What nats-server itself accepts as a top-level key for those four, read off
# server/opts.go at v2.14.6 (the vendored chart's appVersion and image tag):
# :1301 `case "gateway":`, :1306 `case "leaf", "leafnodes":`,
# :1786 `case "websocket", "ws":`, :1791 `case "mqtt":`, all under :1143
# `switch strings.ToLower(k)`, so any casing of these is the same listener.
SIDE_LISTENER_CONFIG_KEYS = ("websocket", "ws", "mqtt", "leafnodes", "leaf", "gateway")


def test_the_side_listener_list_matches_the_upstream_chart():
    """The literal in the template is gated against the vendored chart's own keys."""
    import glob
    import tarfile

    (archive,) = glob.glob(str(CHART / "charts" / "nats-*.tgz"))
    with tarfile.open(archive) as tar:
        upstream = yaml.safe_load(tar.extractfile("nats/values.yaml"))["config"]
    listeners = {
        key
        for key, value in upstream.items()
        if isinstance(value, dict) and {"enabled", "tls"} <= set(value)
    } - {"cluster", "monitor"}
    assert listeners == set(SIDE_LISTENERS), listeners


# THE ROUTE AND GATEWAY LISTENERS ARE REFUSED AT EVERY POSTURE (yaadgaar 667).
# MEASURED on platform fc2989e: `nats.config.cluster.enabled: true` rendered the
# route listener (6222), and `nats.config.gateway.enabled: true` the gateway listener
# (7222), with no `authorization` of their own at TLS off and available. Route and
# gateway peers do not authenticate against the client `authorization.users`, and
# `nats-ingress` admits 6222. Clustering is deferred (yaadgaar 335), so the check
# refuses both until it is designed. LIFT THIS REFUSAL WHEN #335 DESIGNS CLUSTERING.
ROUTE_LISTENERS = {"cluster": "6222", "gateway": "7222"}
POSTURE_BODIES = {"off": {}, "available": NATS_TLS_ONLY, "required": NATS_VERIFIED}


@pytest.mark.parametrize("posture", sorted(POSTURE_BODIES))
@pytest.mark.parametrize("listener", sorted(ROUTE_LISTENERS))
def test_the_route_and_gateway_listeners_are_refused_at_every_posture(tmp_path, listener, posture):
    body = with_changes(POSTURE_BODIES[posture], (("nats", "config", listener, "enabled"), True))
    stderr = contract_refused(tmp_path, body)
    assert f"`nats.config.{listener}.enabled` is true and no {listener} authorization" in stderr, stderr
    assert f"({ROUTE_LISTENERS[listener]})" in stderr, stderr
    assert "yaadgaar 335" in stderr, stderr


@pytest.mark.parametrize("value", ["yes", 1], ids=["string", "int"])
@pytest.mark.parametrize("listener", sorted(ROUTE_LISTENERS))
def test_a_truthy_non_bool_route_switch_is_refused(tmp_path, listener, value):
    """The upstream chart reads `enabled` by truthiness, so the check does too."""
    body = with_changes({}, (("nats", "config", listener, "enabled"), value))
    stderr = contract_refused(tmp_path, body)
    assert f"`nats.config.{listener}.enabled` is true and no {listener} authorization" in stderr, stderr


@pytest.mark.parametrize("posture", sorted(POSTURE_BODIES))
@pytest.mark.parametrize("listener", sorted(ROUTE_LISTENERS))
def test_a_disabled_route_or_gateway_listener_renders(tmp_path, listener, posture):
    body = with_changes(POSTURE_BODIES[posture], (("nats", "config", listener, "enabled"), False))
    result = contract(tmp_path, body)
    assert result.returncode == 0, result.stderr


def test_the_route_refusal_names_its_reason_in_the_template():
    template = (CHART / "templates" / "render-checks.yaml").read_text()
    assert '(list "cluster" "gateway")' in template


@pytest.mark.parametrize("listener", SIDE_LISTENERS)
def test_a_side_listener_under_required_client_auth_is_refused(tmp_path, listener):
    stderr = contract_refused(
        tmp_path, with_changes(NATS_VERIFIED, (("nats", "config", listener, "enabled"), True))
    )
    assert f"`nats.config.{listener}.enabled` is true" in stderr, stderr
    assert "`nats.tls.clientAuth` is \"required\"" in stderr, stderr


def test_the_template_carries_both_listener_lists():
    """The two literals in render-checks.yaml are the two constants above."""
    template = (CHART / "templates" / "render-checks.yaml").read_text()
    for names in (SIDE_LISTENERS, SIDE_LISTENER_CONFIG_KEYS):
        literal = "(list " + " ".join(f'"{n}"' for n in names) + ")"
        assert literal in template, literal


@pytest.mark.parametrize(
    "listener",
    SIDE_LISTENER_CONFIG_KEYS + ("Websocket", "WS", "MQTT", "Leafnodes", "LEAF", "Gateway"),
)
def test_a_side_listener_block_in_the_top_level_merge_is_refused(tmp_path, listener):
    """`nats.config.merge` is mergeOverwritten over the WHOLE rendered config, so it
    can add a listener block without touching `nats.config.<l>.enabled`."""
    stderr = contract_refused(
        tmp_path,
        with_changes(NATS_VERIFIED, (("nats", "config", "merge", listener), {"port": 9999})),
    )
    assert f"`nats.config.merge.{listener}`" in stderr, stderr


@pytest.mark.parametrize("listener", [l for l in SIDE_LISTENERS if l != "gateway"])
def test_a_side_listener_renders_while_client_auth_is_off(tmp_path, listener):
    """No posture is claimed at `off`, so the listener is the adopter's call.
    `gateway` is out of this row: yaadgaar 667 refuses it at every posture."""
    result = contract(
        tmp_path, with_changes(NATS_TLS_ONLY, (("nats", "config", listener, "enabled"), True))
    )
    assert result.returncode == 0, result.stderr


def test_a_disabled_side_listener_under_required_client_auth_renders(tmp_path):
    body = with_changes(NATS_VERIFIED, (("nats", "config", "websocket", "enabled"), False))
    result = contract(tmp_path, body)
    assert result.returncode == 0, result.stderr


# THE CONFIGMAP ITSELF (yaadgaar 489, folded into 169). The upstream chart renders
# `nats.conf` into a ConfigMap through `nats.loadMergePatch`, and
# `nats.configMap.merge` is mergeOverwritten over that whole object, so a `data`
# block there REPLACES the rendered `nats.conf`: every key the arms above read is
# then not what the broker runs. A JSON patch on the object can do the same.
# The merge is refused at every TLS posture (yaadgaar 597); the patch while TLS is on.
CONFIG_MAP_REPLACEMENT = {"nats.conf": "port: 4222\nwebsocket { port: 8080, no_tls: true }\n"}


@pytest.mark.parametrize("key", ["data", "Data", "binaryData", "BINARYDATA"])
def test_a_config_map_merge_that_replaces_the_rendered_config_is_refused(tmp_path, key):
    stderr = contract_refused(
        tmp_path,
        with_changes(NATS_VERIFIED, (("nats", "configMap", "merge", key), CONFIG_MAP_REPLACEMENT)),
    )
    assert f"`nats.configMap.merge.{key}`" in stderr, stderr


def test_the_bypass_is_refused_with_tls_off_too(tmp_path):
    """The red case's premise, at the other posture (yaadgaar 597): with TLS off
    (`clientAuth: off`) the same merge replaced the rendered `nats.conf` wholesale
    at rc=0 on main 1cca4ee, dropping `authorization`. It is refused there too."""
    body = {"nats": {"configMap": {"merge": {"data": CONFIG_MAP_REPLACEMENT}}}}
    stderr = contract_refused(tmp_path, body)
    assert "`nats.configMap.merge.data` is set" in stderr, stderr


def test_a_config_map_patch_is_refused_while_tls_is_on(tmp_path):
    patch = [{"op": "replace", "path": "/data/nats.conf", "value": "port: 4222\n"}]
    stderr = contract_refused(
        tmp_path, with_changes(NATS_VERIFIED, (("nats", "configMap", "patch"), patch))
    )
    assert "`nats.configMap.patch` is not empty while `nats.tls.enabled` is true" in stderr, stderr


def test_a_config_map_merge_of_labels_and_annotations_only_renders(tmp_path):
    body = with_changes(
        NATS_VERIFIED,
        (
            ("nats", "configMap", "merge", "metadata"),
            {"labels": {"team": "a"}, "annotations": {"owner": "a"}},
        ),
    )
    result = contract(tmp_path, body)
    assert result.returncode == 0, result.stderr


# THE REST OF THE OBJECT IS NOT SAFE EITHER (yaadgaar 489, the review of 169).
# `data` is not the only key that takes the rendered `nats.conf` away from the
# broker. A `metadata.name` merge renames the rendered ConfigMap, so a ConfigMap
# the adopter adds under `nats.extraResources` can take the name the pod mounts,
# carrying a plaintext `nats.conf`. A `kind: Secret` merge turns the rendered
# object into a Secret, which the pod's ConfigMap volume does not read. Both
# rendered at rc=0 under NATS_VERIFIED. While TLS is on, `nats.configMap.merge`
# may carry `metadata.labels` and `metadata.annotations` and nothing else.
PLAINTEXT_DECOY = {
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {"name": "nats-config"},
    "data": {"nats.conf": "port: 4222\n"},
}


@pytest.mark.parametrize(
    ("edits", "named"),
    [
        (
            (
                (("nats", "configMap", "merge", "metadata"), {"name": "decoy"}),
                (("nats", "extraResources"), [PLAINTEXT_DECOY]),
            ),
            "`nats.configMap.merge.metadata.name`",
        ),
        (
            ((("nats", "configMap", "merge", "kind"), "Secret"),),
            "`nats.configMap.merge.kind`",
        ),
        (
            ((("nats", "configMap", "merge", "metadata"), {"namespace": "elsewhere"}),),
            "`nats.configMap.merge.metadata.namespace`",
        ),
        (
            ((("nats", "configMap", "merge", "apiVersion"), "v2"),),
            "`nats.configMap.merge.apiVersion`",
        ),
        (
            ((("nats", "configMap", "merge", "metadata"), "decoy"),),
            "`nats.configMap.merge.metadata` is not a map",
        ),
    ],
    ids=["metadata-name-decoy", "kind-secret", "metadata-namespace", "api-version", "metadata-scalar"],
)
def test_a_config_map_merge_beyond_labels_and_annotations_is_refused(tmp_path, edits, named):
    stderr = contract_refused(tmp_path, with_changes(NATS_VERIFIED, *edits))
    assert named in stderr, stderr


# THE CLIENT TLS BLOCK'S KEY CASE (yaadgaar 490, folded into 169). nats-server
# v2.14.6 `parseTLS` reads every key of a TLS block through `strings.ToLower`
# (server/opts.go :5115, :5128), so `Verify: false` beside `verify: true` is the
# same setting twice and the server keeps whichever its map loop reaches last.
# The arm read `verify` and `ca_file` by exact key, so the capitalised twin walked
# past it. Any key there that is not lowercase is refused.
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("Verify", False),
        ("VERIFY", False),
        ("CA_File", "/etc/ssl/certs/ca-certificates.crt"),
        ("Cert_File", "/tmp/other.crt"),
    ],
)
def test_a_client_tls_merge_key_that_is_not_lowercase_is_refused(tmp_path, key, value):
    stderr = contract_refused(
        tmp_path, with_changes(NATS_VERIFIED, ((*UPSTREAM_TLS, "merge", key), value))
    )
    assert f"`nats.config.nats.tls.merge.{key}`" in stderr, stderr
    assert "lowercase" in stderr, stderr


def test_the_verified_step_with_only_lowercase_keys_still_renders(tmp_path):
    # `verify` and `ca_file` only: every other key is off the allowlist (yaadgaar 597).
    result = contract(tmp_path, NATS_VERIFIED)
    assert result.returncode == 0, result.stderr
