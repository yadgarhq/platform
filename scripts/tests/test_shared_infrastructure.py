"""THE SHARED INFRASTRUCTURE: the Gateway listener, Valkey, NATS and the two ingress policies.

WHAT THIS SUITE IS FOR, AND WHY IT IS NOT A CENSUS. Every gate below asserts a
REFERENCE between two objects — a Gateway naming the class this chart renders, a
`parametersRef` resolving to the EnvoyProxy this chart renders, a NetworkPolicy
selecting the pod labels the workload it protects actually carries — and only then
asserts how many of each it examined. Counting objects is the failure this estate
has already shipped once: a binding to a built-in role renders no object, so a
census stays green while the reference is broken. A count is the denominator of a
reference assertion here, never the assertion itself.

THE ONE REFERENCE NO RENDER CAN CHECK, named rather than faked. Both ingress
policies name their CLIENTS by pod labels belonging to charts that are not this
one — `app: gateway` and `app: iam`, which the module charts stamp. Nothing this
chart renders carries those labels, so no render can resolve them. They are
asserted BY VALUE against literals written here, with the count asserted beside
them, and the honest limit of that is stated rather than dressed up: it catches a
label edited in this chart's templates, and it cannot catch a module chart
renaming its own.

WHY NEITHER POLICY TAKES A `clients` VALUES LIST, AND SO CARRIES NO ADR-0664
GUARD. The plan this chart is built from gives `gateway`'s policy — step 7, a
different repository — a `networkPolicy.clients` key and ADR-0664's `fail` beside
it, and gives these two no such key at all. That is the whole reason the guard is
absent here rather than forgotten: ADR-0664 exists for a values list that can
arrive empty and render an allow-all wearing a control's name. A selector written
in the template cannot arrive empty, so the hazard has no way in and a new `fail`
would be a refusal with nothing to refuse. The plan's standing rule — no new
`fail` except where a refusal is the point — is the other half of the same answer.

THE THREE RENDERS, in the plan's own names. R1 is the chart's shipped
`values.yaml`, where every `create` toggle is false and this step renders NOTHING.
R2 is `example/values.yaml`, every `create` true. R3 is R2 with whatever a red case
needs stated explicitly, layered as an overlay so `example/values.yaml` stays the
one source for everything the variant does not change.

EVERY RENDER BELOW THAT ENABLES A TOGGLE PASSES BOTH DECLARED API GROUPS. `fail`
aborts the whole render at the first failing check, so a render naming one group
refuses for the OTHER check's reason — which is the same defect
`test_render_checks.py`'s generalised red case exists to prevent, met here from the
consumer's side.

Run: python3 -m pytest scripts/tests/ -q
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
CHART = REPO / "chart"
ADOPTER_VALUES = REPO / "example" / "values.yaml"

# ── THE GROUPS EVERY ENABLED RENDER MUST NAME ────────────────────────────────
# A LITERAL, and deliberately not `sorted(declared_checks(CHART))` from
# `test_render_checks.py`. A list derived from the chart would follow a check
# deleted from the chart, so every render here would keep passing over one fewer
# group and this suite would stop discriminating at exactly the moment the render
# checks stopped existing. `test_render_checks.py` owns the count of what the
# chart declares; this is the independent restatement that disagrees with it when
# somebody moves one and not the other.
DECLARED_API_VERSIONS = ("cert-manager.io/v1", "gateway.envoyproxy.io/v1alpha1", "postgresql.cnpg.io/v1")

# ── WHAT THIS STEP ADDS, WRITTEN DOWN ────────────────────────────────────────
# Counts are LITERALS for the reason every expected number in this estate is one:
# a number derived from the render agrees with whatever the render happens to be.
EXPECTED_GATEWAY_LISTENER_OBJECTS = 3  # GatewayClass, Gateway, EnvoyProxy
EXPECTED_VALKEY_OBJECTS = 2  # Deployment, Service
EXPECTED_INGRESS_POLICIES = 2  # valkey-ingress, nats-ingress
EXPECTED_DECLARED_DEPENDENCIES = 8  # nats, cert-manager, keda, mariadb-operator, gateway-helm, argo-cd, prometheus, cloudnative-pg

# THE `condition:` OF EVERY DEPENDENCY, BY NAME. LITERAL, for the reason every
# expected number and string in this file is: a value derived from the chart
# agrees with whatever the chart happens to declare. This is the register no
# gate read before this test — `declared_dependencies` returns names only, and
# a chart that declares six dependencies with one condition transposed onto the
# wrong name still passes every other gate in this suite, because nothing else
# reads `dependencies[].condition`. Measured against
# `plans/the-operators-toggle.md`'s dependency table and `chart/Chart.yaml`
# itself, both at `origin/main` on 2026-09-25.
EXPECTED_DECLARED_CONDITIONS = {
    "nats": "nats.create",
    "cert-manager": "operators.certManager.create,operators.create",
    "keda": "operators.keda.create,operators.create",
    "mariadb-operator": "operators.mariadbOperator.create,operators.create",
    "gateway-helm": "operators.envoyGateway.create,operators.create",
    "argo-cd": "operators.argoCd.create,operators.create",
    "prometheus": "operators.prometheus.create,operators.create",
    "cloudnative-pg": "operators.cloudnativePg.create,operators.create",
}

# The clients each policy admits, by value, because they belong to other charts.
EXPECTED_VALKEY_CLIENTS = ["gateway"]
# With the opt-in callers on (`valkey.callers.{rank,embed}.create`, yaadgaar 1433).
EXPECTED_VALKEY_CLIENTS_WITH_CALLERS = ["embed", "gateway", "rank"]
# `audit` answers iam's relay on the broker (audit AU3, ADR-1697).
EXPECTED_NATS_CLIENTS = ["audit", "gateway", "iam"]

# ── THE PORTS ADMITTED FROM EVERY SOURCE, WRITTEN DOWN ───────────────────────
# An ingress rule with no `from` matches ALL sources — every namespace, and
# whatever else the CNI presents (ADR-0664). NEITHER POLICY CARRIES ONE NOW.
# `nats-ingress` used to: the monitoring port was admitted from every source in
# the cluster. It is narrowed to the release namespace, and
# `test_the_monitoring_rule_admits_this_namespace_and_no_other` is the gate that
# says WHICH namespace rather than merely that some source is named.
#
# BOTH EXPECTATIONS BEING EMPTY DOES NOT MAKE THIS VACUOUS. The two red cases
# below construct the non-empty path — one adds a from-less rule, one adds
# `from: []` — and each asserts this census would go red on it. An expectation of
# `set()` is the strongest form this gate takes, not the absence of one.
#
# THIS IS WHAT `EXPECTED_*_CLIENTS` CANNOT SEE. `client_names` walks each rule's
# `from`, so a rule carrying none contributes nothing to it and an allow-all
# leaves the client census reporting the same consumers it always did.
EXPECTED_ALLOW_ALL_PORTS = {"valkey-ingress": set(), "nats-ingress": set()}

# The broker's monitoring port, and the namespace the narrowed rule must name.
# The namespace is a SENTINEL the template could not plausibly contain: it is
# passed as `--namespace` and read back out of the rendered selector, so a
# template that hardcoded a namespace fails rather than agreeing with itself.
MONITORING_PORT = 8222
SENTINEL_NAMESPACE = "sentinel-namespace-1999"
NAMESPACE_LABEL = "kubernetes.io/metadata.name"

# The three Secrets the bootstrap Job mints for the broker, by value, because the
# StatefulSet that reads them belongs to the upstream chart.
EXPECTED_NATS_SECRETS = {"nats-auth", "nats-auth-gateway", "nats-auth-audit"}

# ── THE SERVICE THE CLIENTS DIAL, NAMED FOR EVERY RELEASE ────────────────────
# `plans/retiring-the-deploy-copies.md` step 6a: `iam`'s and `gateway`'s
# `nats.url` default is the unprefixed `nats://nats:4222`, and the upstream
# chart names every object after `<release>-nats` unless `fullnameOverride`
# says otherwise. Five objects, by (kind, name), and literal for the reason
# every expected count in this file is one: read off the render, not derived
# from it.
EXPECTED_NATS_OBJECTS = {
    ("Service", "nats"),
    ("Service", "nats-headless"),
    ("StatefulSet", "nats"),
    ("ConfigMap", "nats-config"),
    ("PodDisruptionBudget", "nats"),
}

# The name inside a request body the bootstrap script POSTs, which is the only place
# a Secret is actually created. MEASURED, not assumed: renaming the created Secret to
# `nats-auth-typo` leaves the string `nats-auth-gateway` in that Job three times over
# — in a comment, in a `mint` line and in an echo — so a substring search over the
# Job's text answers "minted" for a Secret the install never creates. That is exactly
# the typo this gate exists to catch, so the name is read off the body.
MINTED_SECRET = re.compile(
    r'"kind"\s*:\s*"Secret".*?"metadata"\s*:\s*\{\s*"name"\s*:\s*"(?P<name>[^"]+)"',
    re.DOTALL,
)

# The three decoy groups this check could have been written against, and the two
# that would have been wrong. Kept as data so the reason travels with the test.
UPSTREAM_GATEWAY_API_GROUPS = (
    "gateway.networking.k8s.io/v1",
    "gateway.networking.x-k8s.io/v1alpha1",
)


def helm(*arguments: str) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("helm")
    # NOT A SKIP, and ADR-0650 is why. Same wording as this repository's three
    # sibling suites, which made the same decision for the same reason.
    assert binary, (
        "helm is not on PATH. This suite renders the chart, and so does the "
        "`helm lint and render` pre-commit hook — install helm rather than "
        "letting either report a pass it did not earn."
    )
    return subprocess.run([binary, *arguments], capture_output=True, text=True)


def api_version_arguments() -> tuple[str, ...]:
    """`--api-versions <group>` for every group the chart's checks ask for. PURE."""
    return tuple(
        part for group in DECLARED_API_VERSIONS for part in ("--api-versions", group)
    )


def template(chart: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return helm("template", "platform", str(chart), *arguments)


def documents(stdout: str) -> list[dict]:
    return [
        document
        for document in yaml.safe_load_all(stdout)
        if isinstance(document, dict) and document.get("apiVersion")
    ]


def render(chart: Path, *arguments: str) -> list[dict]:
    result = template(chart, *arguments)
    assert result.returncode == 0, result.stderr
    return documents(result.stdout)


def defaults_render(chart: Path = CHART) -> list[dict]:
    """R1 — the chart's shipped values, bare, with no `--api-versions` at all.

    BARE IS THE POINT. A render check may only sit behind a default-false toggle,
    so the defaults must render offline with no flag; passing one here would hide
    a check that had become reachable at the defaults.
    """
    return render(chart)


def adopter_render(chart: Path = CHART, *arguments: str) -> list[dict]:
    """R2 — `example/values.yaml`, every `create` toggle true."""
    return render(
        chart, *api_version_arguments(), "-f", str(ADOPTER_VALUES), *arguments
    )


def overrides(destination: Path, body: str) -> Path:
    """One R3 variant, written as an overlay on R2 rather than as a second copy."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(body)
    return destination


def of_kind(rendered: list[dict], kind: str) -> list[dict]:
    return [document for document in rendered if document.get("kind") == kind]


def one(rendered: list[dict], kind: str) -> dict:
    found = of_kind(rendered, kind)
    assert len(found) == 1, (
        f"expected exactly one {kind} in the render, found {len(found)}: "
        f"{[document['metadata']['name'] for document in found]}"
    )
    return found[0]


def by_name(rendered: list[dict], kind: str, name: str) -> dict:
    found = [
        document
        for document in of_kind(rendered, kind)
        if document["metadata"]["name"] == name
    ]
    assert len(found) == 1, (
        f"expected exactly one {kind} named {name}, found {len(found)} of "
        f"{[document['metadata']['name'] for document in of_kind(rendered, kind)]}"
    )
    return found[0]


def chart_values() -> dict:
    return yaml.safe_load((CHART / "values.yaml").read_text())


def pod_labels(workload: dict) -> dict:
    return workload["spec"]["template"]["metadata"]["labels"]


def client_names(policy: dict) -> list[str]:
    """Every `app:` label the policy's ingress rules admit, sorted. PURE."""
    names = set()
    for rule in policy["spec"]["ingress"]:
        for peer in rule.get("from", []):
            selector = peer.get("podSelector", {}).get("matchLabels", {})
            if "app" in selector:
                names.add(selector["app"])
    return sorted(names)


def from_less_rules(policy: dict) -> list[dict]:
    """Every ingress rule that names NO source, i.e. every rule admitting all of them. PURE.

    `not rule.get("from")` rather than `"from" not in rule`, and the difference is
    the whole gate. A rule carrying `from: []` is the SAME allow-all to the API
    server as a rule carrying no `from` key at all — ADR-0664 read it off the
    OpenAPI description compiled into the kubectl binary: "If this field is empty or
    missing, this rule matches all sources". The empty-list shape is also the one a
    values override or a `range` over an empty list produces, so a predicate keyed
    on the missing KEY would miss the shape most likely to arrive.
    """
    return [rule for rule in policy["spec"]["ingress"] if not rule.get("from")]


def minted_secret_names_in(script: str) -> list[str]:
    """Every Secret name one bootstrap script CREATES, in order, off the request body. PURE.

    THE MATCHER ITSELF, LIFTED OUT SO THE SIBLING SUITE SHARES IT RATHER THAN
    RESTATES IT, and ADR-0679 is why. `test_bootstrap.py` answered the same
    question — what does this render create — from the `create <name>` shell
    ARGUMENT, which reaches the Job's log lines and never the POSTed body. That is
    the defect the docstring below records, re-derived in a second file. It calls
    this function now.

    A LIST RATHER THAN A SET, AND MULTIPLICITY IS THE WHOLE REASON: two request
    bodies carrying ONE name is a real failure that a set reports as a pass. The
    Job POSTs both, is answered 201 then 409, and reports both created, while the
    second body's `stringData` never lands.

    WITNESSED RATHER THAN ASSERTED HERE, by
    `test_bootstrap.py::test_a_duplicate_body_name_reddens_the_minted_set`. That
    case adds a fourth `create` under a name the Job already mints. On this list the
    minted-set census reddens; deduplicate this function and the census returns an
    EMPTY failure list on the same chart. It is the ONLY case in the suite that
    moves — deduplicating here left `1 failed, 107 passed` on both helm binaries when
    that was measured — because every other gate reads the shipped chart, which
    carries no duplicate. The sibling case beside it adds a NEW name,
    `test_minting_the_data_bearing_key_unguarded_reddens_the_minted_set`, and so
    cannot tell a list from a set at all.

    ORDER IS NOT A REASON, and this docstring claimed it was. `minted_set_failures`
    applies `sorted()` to BOTH sides, so `sorted(a_set)` would compare fine there;
    what that comparison actually needs from a list is the repeated element. The two
    `!= [literal]` comparisons in `test_bootstrap.py` do require a list, but that is
    the code as written rather than a correctness argument for one: a set never
    equals a list, so those gates would fail ALWAYS and LOUDLY, not silently.
    """
    return [match.group("name") for match in MINTED_SECRET.finditer(script)]


def minted_secret_names(rendered: list[dict]) -> set[str]:
    """Every Secret name a bootstrap Job actually CREATES, read off the request body. PURE.

    NOT A SUBSTRING SEARCH OVER THE JOB'S TEXT, and the difference was measured
    rather than argued: renaming the Secret the script creates to `nats-auth-typo`
    leaves the old name in the Job in a comment, in a `mint` line and in an echo, so
    a substring form reports it minted and the gate passes over an install whose
    broker waits forever on a Secret nothing creates. The request body is where a
    Secret is made, so the body is what this reads.

    READ OFF `command` AND `args`, NEVER OFF `yaml.dump(job)`. Measured: the dump
    escapes every quote in the script and wraps its lines, so the JSON bodies do not
    survive it and a pattern run over the dump matches NOTHING — a gate that reports
    every Secret as unminted, which is red for the wrong reason rather than green for
    the wrong reason, and just as useless.
    """
    script = "\n".join(
        part
        for job in of_kind(rendered, "Job")
        for container in job["spec"]["template"]["spec"]["containers"]
        for part in (container.get("command") or []) + (container.get("args") or [])
    )
    return set(minted_secret_names_in(script))


def secret_names(workload: dict) -> set[str]:
    """Every Secret name the workload's containers read through `secretKeyRef`. PURE.

    Over ALL containers rather than the first: the broker's pod carries a `reloader`
    sidecar beside `nats`, and a credential moved onto a sidecar is still a
    credential this install has to mint.
    """
    return {
        variable["valueFrom"]["secretKeyRef"]["name"]
        for container in workload["spec"]["template"]["spec"]["containers"]
        for variable in container.get("env") or []
        if "secretKeyRef" in (variable.get("valueFrom") or {})
    }


def broker_password_secrets(stateful_set: dict) -> set[str]:
    """Every Secret the broker's containers read, through `env` OR a mounted volume,
    minus `nats-tls` (cert-manager's, not the bootstrap Job's). PURE.

    BOTH PATHS, because ledger 1440 (ADR-0924) moved both passwords from
    `secretKeyRef` to mounted directories, the way ledger 1437 moved valkey's: a
    gate that read `env` alone would find nothing. Over ALL containers, because a
    credential mounted into the reloader is still one this install has to mint.
    """
    spec = stateful_set["spec"]["template"]["spec"]
    mounted = {
        mount["name"]
        for container in spec["containers"]
        for mount in container.get("volumeMounts") or []
    }
    from_volumes = {
        volume["secret"]["secretName"]
        for volume in spec.get("volumes") or []
        if "secret" in volume and volume["name"] in mounted
    }
    return (secret_names(stateful_set) | from_volumes) - {"nats-tls"}


def broker_ports(rendered: list[dict]) -> set[int]:
    """Every port the UPSTREAM chart's render serves on the broker. PURE.

    SERVICES AND `containerPorts` BOTH, through ONE function so the gate and its red
    case cannot come to read different things. A Service is not the whole list of
    what a pod serves: a listener opened on the pod with no Service in front of it is
    reachable at the pod IP, denied by a policy that does not name it, and invisible
    to a gate that reads Services alone.
    """
    return {
        port["port"]
        for service in of_kind(rendered, "Service")
        if service["metadata"]["name"] != chart_values()["valkey"]["name"]
        for port in service["spec"]["ports"]
    } | {
        port["containerPort"]
        for container in one(rendered, "StatefulSet")["spec"]["template"]["spec"][
            "containers"
        ]
        for port in container.get("ports") or []
    }


def nats_object_names(rendered: list[dict]) -> list[tuple[str, str]]:
    """Every (kind, name) the broker SUBCHART renders, sorted. PURE.

    Selected by `app.kubernetes.io/name: nats` — the label the upstream chart
    stamps from its OWN chart name, unaffected by `fullnameOverride` — rather
    than by a name pattern, because the whole point of this list is to keep
    naming the same five objects THROUGH the rename `fullnameOverride`
    performs. `nats-ingress`, this chart's own NetworkPolicy, carries no such
    label and is excluded on purpose: it is not one of the five.
    """
    return sorted(
        (document["kind"], document["metadata"]["name"])
        for document in rendered
        if document.get("metadata", {}).get("labels", {}).get(
            "app.kubernetes.io/name"
        )
        == "nats"
    )


def policy_ports(policy: dict) -> set[int]:
    return {
        port["port"]
        for rule in policy["spec"]["ingress"]
        for port in rule.get("ports", [])
    }


def rules_admitting(policy: dict, port: int) -> list[dict]:
    """Every ingress rule of `policy` that names `port`. PURE.

    RETURNS THE LIST RATHER THAN THE RULE, and the caller asserts its length. A
    helper that returned "the" rule would have to pick one when a policy names the
    same port twice — two rules on one port are an OR, so a second one widens what
    is admitted while the first still reads correctly — and it would have to raise
    or return `None` when there are none, which is the shape that lets a caller
    written as `for rule in ...:` pass over an empty list in silence.
    """
    return [
        rule
        for rule in policy["spec"]["ingress"]
        if any(named["port"] == port for named in rule.get("ports", []))
    ]


def without_the_monitoring_from(text: str) -> str:
    """`templates/ingress-policies.yaml` with the monitoring rule's `from` cut out.

    THE RESULT IS THE RULE `main` SHIPPED — a bare `- ports:` on 8222, admitting
    every source in the cluster. Written as an index walk from the rule's own
    comment heading rather than as a `str.replace` of the whole block, because a
    replace whose pattern drifts returns the text UNCHANGED and `chart_with`'s
    tripwire would then be the only thing standing between this red case and a
    silent pass. `str.index` raises instead, naming the anchor that moved.
    """
    heading = text.index("# THE MONITORING PORT")
    start = text.index("    - from:\n", heading)
    ports = text.index("      ports:\n", start)
    return text[:start] + "    - ports:\n" + text[ports + len("      ports:\n") :]


def chart_with(destination: Path, relative: str, edit) -> Path:
    """A throwaway copy of the chart with one template rewritten. Red cases only.

    THE EDIT IS ASSERTED TO HAVE LANDED, and that is not ceremony. A `str.replace`
    whose pattern no longer matches the template returns the text UNCHANGED, so the
    red case would render the real chart, find the reference intact and report a
    pass — a red case that silently stopped constructing anything. Every caller
    below reaches this through one function so the tripwire cannot be forgotten in
    one of them.
    """
    copy = destination / "chart"
    shutil.copytree(CHART, copy)
    target = copy / relative
    before = target.read_text()
    after = edit(before)
    assert after != before, (
        f"the red case's edit to {relative} matched nothing, so this case is "
        f"rendering the chart unchanged and proving nothing"
    )
    target.write_text(after)
    return copy


# ── R1: THE CHART'S OWN DEFAULTS RENDER NONE OF THIS ─────────────────────────


def test_the_defaults_render_none_of_this_steps_objects():
    """R1 — asserted as an equality against zero, never as a skip.

    The chart installs on a bare cluster rendering nothing and requiring no CRD
    (ADR-0752), and that is a property of the RENDER rather than of the values
    file somebody read. The kinds are enumerated rather than counted in the
    aggregate so the failure names which one survived.
    """
    rendered = defaults_render()
    for kind in (
        "GatewayClass",
        "Gateway",
        "EnvoyProxy",
        "Deployment",
        "Service",
        "NetworkPolicy",
        "StatefulSet",
    ):
        found = of_kind(rendered, kind)
        assert found == [], (
            f"the chart's own defaults rendered {len(found)} {kind} objects, "
            f"{[document['metadata']['name'] for document in found]}; every "
            f"`create` toggle is false there and the render must be empty"
        )


def test_a_create_toggle_true_at_the_defaults_reddens_the_zero(tmp_path):
    """R1's red case, and it is a VALUES flip rather than a template edit.

    Without this the zero above is the "cannot fail because it examined nothing"
    form: a template that rendered no Gateway under any values at all would pass
    it. Each toggle is flipped on its own, so the failure names which one.
    """
    for toggle, kind in (
        ("gatewayListener", "Gateway"),
        ("valkey", "Deployment"),
        # THE THIRD TOGGLE, AND IT RENDERS THE MOST. `nats.create` is a dependency
        # `condition` rather than a template `if`, so it switches the whole subchart
        # on: six objects at the defaults, the StatefulSet among them. Left out, the
        # zero above passed over a chart whose `condition` had been deleted.
        ("nats", "StatefulSet"),
    ):
        # B-N2: the broker's two TLS keys are required while `nats.create` is
        # true. B-V2: the cache's three, the same way, while `valkey.create` is.
        if toggle == "nats":
            required = '  tls:\n    enabled: false\n    clientAuth: "off"\n'
        elif toggle == "valkey":
            required = '  tls:\n    enabled: false\n    clientAuth: "off"\n    plaintext: true\n'
        else:
            required = ""
        values = overrides(
            tmp_path / f"{toggle}.yaml", f"{toggle}:\n  create: true\n{required}"
        )
        rendered = render(CHART, *api_version_arguments(), "-f", str(values))
        assert of_kind(rendered, kind), (
            f"{toggle}.create was turned true over the chart's defaults and no "
            f"{kind} rendered, so the zero above is passing over a template that "
            f"cannot produce one"
        )


# ── THE GATEWAY LISTENER ─────────────────────────────────────────────────────


def test_the_gateway_names_the_class_this_chart_renders():
    """THE REFERENCE, not a census: a Gateway naming a class nobody created.

    A Gateway whose `gatewayClassName` matches no GatewayClass stays
    `Accepted=False` with no controller ever looking at it, which reads as a
    broken Gateway rather than a missing object. Counting the two objects would
    not see it — both render.
    """
    rendered = adopter_render()
    gateway_class = one(rendered, "GatewayClass")
    gateway = one(rendered, "Gateway")

    assert gateway["spec"]["gatewayClassName"] == gateway_class["metadata"]["name"], (
        f"the Gateway names class {gateway['spec']['gatewayClassName']} and this "
        f"chart renders {gateway_class['metadata']['name']}, so the Gateway would "
        f"sit Accepted=False with nothing reconciling it"
    )
    assert (
        gateway_class["spec"]["controllerName"]
        == chart_values()["gatewayListener"]["controllerName"]
    )


def test_a_gateway_naming_another_class_reddens_the_reference(tmp_path):
    """The red case, and it is a TEMPLATE edit by construction.

    Both names come from one values key, which is what makes the reference hold
    under every values file — so a values flip moves both and cannot break it.
    The constructible break is a template that stops reading that key, which is
    exactly the edit a reader tidying the template might make.
    """
    copy = chart_with(
        tmp_path,
        "templates/gateway-listener.yaml",
        lambda text: text.replace(
            '{{- dict "gatewayClassName" $listener.className | toYaml | nindent 2 }}',
            "gatewayClassName: some-other-class",
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    gateway = one(rendered, "Gateway")
    gateway_class = one(rendered, "GatewayClass")
    assert gateway["spec"]["gatewayClassName"] != gateway_class["metadata"]["name"], (
        "the red case rewrote the Gateway's class name and the render still "
        "agreed, so this construction is testing nothing"
    )


def test_the_parametersRef_resolves_to_the_envoyproxy_this_chart_renders():
    """THE GATE THAT A CENSUS CANNOT BE: group, kind AND name, all three.

    `spec.infrastructure.parametersRef` is a reference by group, kind and name to
    an object in the Gateway's own namespace. A ref naming an EnvoyProxy that does
    not exist leaves the Gateway provisioned with the chart's defaults — two
    replicas become one, the NodePort pinning is silently dropped — while both
    objects render and every count agrees.
    """
    rendered = adopter_render()
    gateway = one(rendered, "Gateway")
    envoy_proxy = one(rendered, "EnvoyProxy")
    reference = gateway["spec"]["infrastructure"]["parametersRef"]

    assert reference["kind"] == envoy_proxy["kind"], reference
    assert reference["name"] == envoy_proxy["metadata"]["name"], (
        f"the Gateway's parametersRef names EnvoyProxy {reference['name']} and this "
        f"chart renders {envoy_proxy['metadata']['name']}, so the Gateway would be "
        f"provisioned from the controller's defaults with nothing saying so"
    )
    assert reference["group"] == envoy_proxy["apiVersion"].split("/")[0], (
        f"the parametersRef group {reference['group']} is not the group the "
        f"rendered EnvoyProxy carries, {envoy_proxy['apiVersion']}"
    )
    # NEITHER CARRIES AN EXPLICIT NAMESPACE, which is what puts both in the
    # release namespace and makes the namespace-implicit `parametersRef` resolve.
    # A namespace pinned on one of the two would send the reference across a
    # boundary it cannot cross, and the Gateway would provision from the
    # controller's defaults with nothing saying so.
    assert "namespace" not in envoy_proxy["metadata"], envoy_proxy["metadata"]
    assert "namespace" not in gateway["metadata"], gateway["metadata"]


def test_a_parametersRef_naming_nothing_reddens_the_gate(tmp_path):
    """The red case: the ref points at a name the render does not produce."""
    copy = chart_with(
        tmp_path,
        "templates/gateway-listener.yaml",
        lambda text: text.replace(
            '      {{- dict "name" $listener.envoyProxy.name | toYaml | nindent 6 }}',
            "\n      name: no-such-envoyproxy",
            1,
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    gateway = one(rendered, "Gateway")
    envoy_proxy = one(rendered, "EnvoyProxy")
    assert (
        gateway["spec"]["infrastructure"]["parametersRef"]["name"]
        != envoy_proxy["metadata"]["name"]
    ), "the red case rewrote the parametersRef and the render still agreed"


def test_the_listener_serves_the_secret_the_edge_certificate_writes():
    """A REFERENCE ACROSS TWO TOGGLES, and the reason the two names are separate keys.

    The listener's `certificateRefs` names a SECRET; `edgeTLS` renders the
    Certificate that writes it. They are separate values keys on purpose — an
    adopter may terminate on a Secret their own tooling populates, with
    `edgeTLS.create` false and no Certificate in the render at all — so the
    agreement is an invariant that holds only when BOTH toggles are on, which is
    exactly the shape a gate has to carry rather than a template.
    """
    rendered = adopter_render()
    gateway = one(rendered, "Gateway")
    certificate = by_name(rendered, "Certificate", chart_values()["edgeTLS"]["name"])

    (listener,) = gateway["spec"]["listeners"]
    (certificate_ref,) = listener["tls"]["certificateRefs"]
    assert certificate_ref["kind"] == "Secret", certificate_ref
    assert certificate_ref["name"] == certificate["spec"]["secretName"], (
        f"the listener terminates on Secret {certificate_ref['name']} and the edge "
        f"Certificate writes {certificate['spec']['secretName']}, so the Gateway "
        f"would wait on a Secret nothing in this install produces"
    )
    assert listener["hostname"] in certificate["spec"]["dnsNames"], (
        f"the listener serves {listener['hostname']} and the edge certificate names "
        f"{certificate['spec']['dnsNames']}, so verification fails after signing "
        f"succeeds"
    )


def test_a_listener_secret_nothing_writes_reddens_the_gate(tmp_path):
    """The red case, and this one IS a values flip.

    Because the two names are separate keys, an adopter can put them out of step
    without touching a template — which is the failure this gate exists for.
    """
    values = overrides(
        tmp_path / "other-secret.yaml",
        "gatewayListener:\n  certificateSecretName: not-the-edge-secret\n",
    )
    rendered = adopter_render(CHART, "-f", str(values))
    gateway = one(rendered, "Gateway")
    certificate = by_name(rendered, "Certificate", chart_values()["edgeTLS"]["name"])
    (listener,) = gateway["spec"]["listeners"]
    (certificate_ref,) = listener["tls"]["certificateRefs"]
    assert certificate_ref["name"] != certificate["spec"]["secretName"], (
        "the red case pointed the listener at another Secret and the render still "
        "agreed, so this construction is testing nothing"
    )


def prune_false(document: dict) -> bool:
    """True when `document` carries argocd's non-prune sync-option. PURE.

    `sync-options` is argocd's own COMMA-SEPARATED gate form: an object may
    carry `Prune=false` alongside other options, e.g. `Prune=false,Delete=false`,
    so an exact `==` against the whole annotation value misses that case.
    """
    value = document.get("metadata", {}).get("annotations", {}).get(
        "argocd.argoproj.io/sync-options"
    )
    return "Prune=false" in [option.strip() for option in str(value).split(",")]


def test_prune_false_accepts_a_multi_value_sync_options_annotation():
    """argocd's gate form is comma-separated: `Prune=false` need not stand alone.

    An object that also opts out of `Delete` carries
    `Prune=false,Delete=false` in the one annotation, and `prune_false` must
    still read true — an exact `==` against the whole value would miss it.
    """
    document = {
        "metadata": {
            "annotations": {
                "argocd.argoproj.io/sync-options": "Prune=false,Delete=false"
            }
        }
    }
    assert prune_false(document), (
        "prune_false missed Prune=false inside a multi-value sync-options "
        "annotation"
    )


def test_every_edge_object_is_protected_from_a_prune():
    """ADR-0851: argocd never prunes an object whose loss takes the edge down.

    THE FOUR OBJECTS, AND WHY EACH ONE QUALIFIES. The GatewayClass, the Gateway
    and the EnvoyProxy are the "three objects and one toggle" this file's own
    header describes — none usable without the other two — and the edge
    Certificate is the leaf the listener terminates on (asserted above by
    `test_the_listener_serves_the_secret_the_edge_certificate_writes`). None of
    the four has a Helm-side replacement: an argocd prune of any one drops the
    edge, and no render check can see that coming, because this is an argocd
    sync-option on the object, not a Helm chart shape.
    """
    rendered = adopter_render()
    gateway_class = one(rendered, "GatewayClass")
    gateway = one(rendered, "Gateway")
    envoy_proxy = one(rendered, "EnvoyProxy")
    certificate = by_name(rendered, "Certificate", chart_values()["edgeTLS"]["name"])

    for document in (gateway_class, gateway, envoy_proxy, certificate):
        assert prune_false(document), (
            f"{document['kind']} {document['metadata']['name']} carries no "
            f"argocd.argoproj.io/sync-options: Prune=false, so argocd may prune "
            f"it on a diff and take the edge down with it (ADR-0851)"
        )


def test_an_edge_object_losing_the_annotation_reddens_the_gate(tmp_path):
    """The red case, and it is a TEMPLATE edit by construction.

    Only the GatewayClass's copy of the annotation is cut, which is enough: the
    gate above checks all four independently, so a single missing annotation on
    any one of them has to turn it red.
    """
    copy = chart_with(
        tmp_path,
        "templates/gateway-listener.yaml",
        lambda text: text.replace(
            "  annotations:\n"
            "    argocd.argoproj.io/sync-options: Prune=false\n",
            "",
            1,
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    gateway_class = one(rendered, "GatewayClass")
    assert not prune_false(gateway_class), (
        "the red case removed the GatewayClass's annotation and the render "
        "still carried it, so this construction is testing nothing"
    )


def test_the_gateway_listener_renders_the_objects_it_counts():
    """The denominator, asserted rather than assumed."""
    rendered = adopter_render()
    found = (
        of_kind(rendered, "GatewayClass")
        + of_kind(rendered, "Gateway")
        + of_kind(rendered, "EnvoyProxy")
    )
    assert len(found) == EXPECTED_GATEWAY_LISTENER_OBJECTS, (
        f"expected {EXPECTED_GATEWAY_LISTENER_OBJECTS} listener objects, found "
        f"{len(found)}: {[document['kind'] for document in found]}"
    )


def test_the_listener_toggle_switches_every_one_of_them_off(tmp_path):
    """`gatewayListener.create` false removes all three and nothing else."""
    values = overrides(
        tmp_path / "listener-off.yaml", "gatewayListener:\n  create: false\n"
    )
    rendered = adopter_render(CHART, "-f", str(values))
    for kind in ("GatewayClass", "Gateway", "EnvoyProxy"):
        assert of_kind(rendered, kind) == [], (
            f"gatewayListener.create is false and a {kind} rendered anyway"
        )
    assert of_kind(rendered, "NetworkPolicy"), (
        "turning the listener off also removed the ingress policies, so the "
        "toggle reaches objects that are not its own"
    )


# ── VALKEY ───────────────────────────────────────────────────────────────────


def test_the_valkey_service_selects_the_pods_the_deployment_creates():
    """THE REFERENCE. A Service whose selector matches no pod has empty endpoints.

    `kubectl get svc` prints it, `kubectl describe` prints it, and every count
    agrees — the caller simply gets connection refused. Only comparing the
    selector with the pod template's own labels sees it.
    """
    rendered = adopter_render()
    deployment = by_name(rendered, "Deployment", chart_values()["valkey"]["name"])
    service = by_name(rendered, "Service", chart_values()["valkey"]["name"])

    labels = pod_labels(deployment)
    missing = {
        key: value
        for key, value in service["spec"]["selector"].items()
        if labels.get(key) != value
    }
    assert not missing, (
        f"the valkey Service selects {missing} and the Deployment's pods carry "
        f"{labels}, so the Service has no endpoints and every count still agrees"
    )
    assert deployment["spec"]["selector"]["matchLabels"].items() <= labels.items()


def valkey_password_secrets(deployment: dict) -> set[str]:
    """Every Secret the valkey container reads, through `env` OR a mounted volume,
    minus `valkey-tls` (cert-manager's, not the bootstrap Job's). PURE.

    BOTH PATHS, because ledger 1437 moved the password from `secretKeyRef` to a
    mounted file: a gate that read `env` alone would find nothing and either crash
    or — worse, once `env` exists for another reason — call an open cache fine.
    """
    spec = deployment["spec"]["template"]["spec"]
    (container,) = spec["containers"]
    mounted = {m["name"] for m in container.get("volumeMounts") or []}
    from_volumes = {
        volume["secret"]["secretName"]
        for volume in spec.get("volumes") or []
        if "secret" in volume and volume["name"] in mounted
    }
    from_env = {
        variable["valueFrom"]["secretKeyRef"]["name"]
        for variable in container.get("env") or []
        if "secretKeyRef" in (variable.get("valueFrom") or {})
    }
    return (from_volumes | from_env) - {"valkey-tls"}


def test_the_valkey_deployment_mounts_the_secret_the_bootstrap_job_mints():
    """A REFERENCE ACROSS TWO TOGGLES AGAIN, and this one loses the cache when broken.

    `bootstrap.create` renders the Job that creates `valkey-password`; this
    Deployment consumes it by name. A disagreement leaves the pod in
    `ContainerCreating` for the lifetime of the install, which is the failure the
    bootstrap Jobs exist to move earlier.

    THE MINTED SIDE IS READ OFF THE REQUEST BODY, through the same
    `minted_secret_names` the broker's gate below uses. It did not used to be, and
    what the substring form cost was MEASURED rather than argued: with `minted`
    computed as `if name in yaml.dump(job)`, renaming the Secret the script CREATES
    to `valkey-password-typo` — the `"metadata":{"name":...}` of the POSTed body,
    the one field the API server reads — left `valkey-password` in that same Job in
    a `mint` line and in a `create` line, so the dump still carried it, this gate
    still called it minted, and THE WHOLE SUITE REPORTED 107 PASSED over an install
    whose cache sits in `ContainerCreating` for its lifetime. The body is where a
    Secret is made, so the body is what this reads.
    """
    rendered = adopter_render()
    deployment = by_name(rendered, "Deployment", chart_values()["valkey"]["name"])
    referenced = valkey_password_secrets(deployment)
    minted = minted_secret_names(rendered)
    assert referenced, "the valkey container reads no Secret, so the cache is open"
    assert referenced <= minted, (
        f"the valkey container mounts {sorted(referenced)} and the bootstrap Jobs "
        f"in this render mint {sorted(minted)}, so the pod waits on a Secret "
        f"nothing in this install creates"
    )


def test_a_valkey_secret_nothing_mints_reddens_the_gate(tmp_path):
    """The red case: a values flip that renames the Secret the container reads.

    THE "NOTHING MINTS IT" HALF IS READ OFF THE REQUEST BODY TOO. A guard phrased
    as `"nobody-mints-this" not in yaml.dump(job)` asks whether the name appears
    ANYWHERE in the Job's text, which is a broader question than the one this red
    case has to answer and is not the question the gate above asks — and a red case
    that checks something other than its gate is how the substring form survived in
    that gate for a round. `minted` is asserted non-empty first, because "not among
    the minted names" proves nothing when nothing is named.
    """
    values = overrides(
        tmp_path / "other-password.yaml",
        "valkey:\n  passwordSecret:\n    name: nobody-mints-this\n",
    )
    rendered = adopter_render(CHART, "-f", str(values))
    deployment = by_name(rendered, "Deployment", chart_values()["valkey"]["name"])
    referenced = valkey_password_secrets(deployment)
    assert referenced == {"nobody-mints-this"}, referenced
    minted = minted_secret_names(rendered)
    assert minted, "the render mints no Secret at all, so this red case checks nothing"
    assert "nobody-mints-this" not in minted, (
        f"the red case renamed the Secret and a bootstrap Job minted it anyway; "
        f"the render mints {sorted(minted)}"
    )


def test_the_broker_reads_the_secrets_the_bootstrap_job_mints():
    """THE BROKER'S HALF OF THE GATE ABOVE, and it was the half that had none.

    `bootstrap.create` renders the Job that creates `valkey-password`, `nats-auth`
    AND `nats-auth-gateway`. The Deployment's reference to the first was gated; the
    StatefulSet's reference to the other two was not, and it is the SAME failure with
    the same shape — a values flip renaming either Secret leaves the broker in
    `ContainerCreating` for the lifetime of the install, which is exactly the failure
    the bootstrap Jobs exist to move earlier.

    IT CROSSES A CHART BOUNDARY, WHICH THE VALKEY TWIN DOES NOT. The StatefulSet is
    the upstream chart's, built from `nats.container.env` in this chart's
    `values.yaml`; the Job is this chart's, and mints the names as literals in its
    script. Nothing keeps the two in step but this comparison.

    TWO SECRETS AND NOT ONE, asserted as an equality. They are separate Secrets
    rather than two keys on one because the Job's Role grants `create` alone, so a
    second key on an already-created Secret would 409 forever; a gate satisfied by
    one of them would pass a render that had lost `gateway`'s credential.

    THE MINTED SIDE IS READ OFF THE REQUEST BODY, NOT OFF THE JOB'S TEXT. Measured
    while building it: renaming the created Secret to `nats-auth-typo` leaves the
    old name elsewhere in the same Job, so a substring search reports it minted and
    the gate passes over the failure it exists to catch. The valkey twin above was
    written against `yaml.dump` and did exactly that for a round — the same mutation
    against `valkey-password` left the whole suite at 107 passed — so it now shares
    `minted_secret_names` with this gate. NEITHER READS A DUMP, and the asymmetry
    this paragraph used to record is gone.
    """
    rendered = adopter_render()
    stateful_set = one(rendered, "StatefulSet")
    referenced = broker_password_secrets(stateful_set)
    minted = minted_secret_names(rendered)

    assert referenced == EXPECTED_NATS_SECRETS, (
        f"the broker's containers read {sorted(referenced)}; "
        f"{sorted(EXPECTED_NATS_SECRETS)} is one account per service and a missing "
        f"one is a service whose access cannot be revoked on its own"
    )
    assert referenced <= minted, (
        f"the broker's containers read {sorted(referenced)} and the bootstrap Jobs "
        f"in this render mint {sorted(minted)}, so the pod waits in "
        f"ContainerCreating on a Secret nothing in this install creates"
    )


def test_a_broker_secret_nothing_mints_reddens_the_gate(tmp_path):
    """The red case: a values flip that renames one Secret the StatefulSet reads.

    THE VALUES FLIP NOW REFUSES. An adopter used to copy the chart's
    `nats.podTemplate.patch` and change one `secretName`, the only way to edit one
    entry of a list Helm replaces whole. Since yaadgaar 544 that list must be the
    chart's own, so the render refuses the flip, and this test asserts that
    refusal. The gate keeps its red case on the RENDERED StatefulSet instead: the
    Secret is renamed there, which is what the gate reads, so a rename that
    reaches the StatefulSet another way is still caught.
    """
    patch = chart_values()["nats"]["podTemplate"]["patch"]
    for op in patch:
        # The `$tplYamlSpread` entry (yaadgaar 555) carries no `value`.
        if "value" in op and op["value"]["secret"]["secretName"] == "nats-auth":
            op["value"]["secret"]["secretName"] = "nobody-mints-this"
    values = overrides(
        tmp_path / "other-broker-password.yaml",
        yaml.safe_dump({"nats": {"podTemplate": {"patch": patch}}}),
    )
    # SINCE YAADGAAR 544 THE RENDER ITSELF REFUSES THIS FLIP: `nats.podTemplate.patch`
    # must be the chart's own list. The gate is still the one that would catch a
    # rename that reaches the StatefulSet another way, so its red case renames the
    # Secret in the RENDERED StatefulSet instead, which is what the gate reads.
    refused = template(CHART, *api_version_arguments(), "-f", str(ADOPTER_VALUES), "-f", str(values))
    assert refused.returncode != 0, "a renamed broker Secret in `nats.podTemplate.patch` rendered"
    assert "`nats.podTemplate.patch` is not the chart's own list" in refused.stderr, refused.stderr
    rendered = adopter_render()
    stateful_set = one(rendered, "StatefulSet")
    for volume in stateful_set["spec"]["template"]["spec"]["volumes"]:
        if volume.get("secret", {}).get("secretName") == "nats-auth":
            volume["secret"]["secretName"] = "nobody-mints-this"
    referenced = broker_password_secrets(stateful_set)

    assert "nobody-mints-this" in referenced, referenced
    assert referenced != EXPECTED_NATS_SECRETS, referenced
    minted = minted_secret_names(rendered)
    assert minted, "the render mints no Secret at all, so this red case checks nothing"
    assert "nobody-mints-this" not in minted, (
        f"the red case renamed the Secret and a bootstrap Job minted it anyway; "
        f"the render mints {sorted(minted)}"
    )


def test_the_valkey_toggle_switches_its_objects_off(tmp_path):
    values = overrides(tmp_path / "valkey-off.yaml", "valkey:\n  create: false\n")
    rendered = adopter_render(CHART, "-f", str(values))
    name = chart_values()["valkey"]["name"]
    assert [
        document
        for document in rendered
        if document["metadata"]["name"] == name
    ] == [], "valkey.create is false and a valkey object rendered anyway"


# ── THE BROKER'S NAME, FOR EVERY RELEASE ─────────────────────────────────────


def test_the_broker_renders_the_service_the_clients_already_dial():
    """`plans/retiring-the-deploy-copies.md` step 6a, this chart's half of it.

    `iam` and `gateway` both default `nats.url` to `nats://nats:4222` —
    unprefixed. The upstream chart names every object after `<release>-nats`
    unless `fullnameOverride` says otherwise, so a release not literally
    called `nats` renders a broker its own clients cannot dial by default.
    `fullnameOverride: nats` in THIS chart's `nats:` block fixes that for
    every release name, not only this chart's own.

    THE FIVE, LISTED AND COUNTED, because the retiring plan's B5 step reads
    this exact list off this exact fix ("the five NATS objects") and a count
    that silently became four or six there would be a defect this gate never
    saw.
    """
    rendered = adopter_render()
    names = nats_object_names(rendered)
    assert len(names) == len(EXPECTED_NATS_OBJECTS) == 5, names
    assert set(names) == EXPECTED_NATS_OBJECTS, names
    assert by_name(rendered, "Service", "nats"), (
        "the clients' unprefixed default, nats://nats:4222, has no Service to "
        "resolve"
    )


def test_a_removed_override_reddens_the_broker_name_gate(tmp_path):
    """The red case: strip `fullnameOverride` and the release prefix comes back.

    `adopter_render` sources `example/values.yaml`, which sets `nats.create`
    alone — it does not touch `fullnameOverride` — so this red case has to
    reach into THIS chart's own default and remove it there, in a copy, rather
    than override a key `example/values.yaml` never sets.
    """
    stripped = chart_with(
        tmp_path,
        "values.yaml",
        lambda text: text.replace("  fullnameOverride: nats\n", ""),
    )
    rendered = adopter_render(stripped)
    assert set(nats_object_names(rendered)) != EXPECTED_NATS_OBJECTS, (
        "fullnameOverride was stripped from a copy of this chart's defaults and "
        "the broker's names were unaffected, so this red case is testing nothing"
    )
    assert not [
        document
        for document in of_kind(rendered, "Service")
        if document["metadata"]["name"] == "nats"
    ], "Service/nats rendered even without the override"


# ── THE TWO INGRESS POLICIES ─────────────────────────────────────────────────


def test_the_valkey_policy_selects_the_pods_this_chart_renders():
    """THE REFERENCE. A podSelector matching nothing is accepted and protects nothing.

    ADR-0685 records that this estate has no control refusing a policy whose
    selector matches nothing, and ADR-0592 records that a passing kubelet probe
    carries no information either way. So the only instrument is this comparison
    against the pod template the same render produces.
    """
    rendered = adopter_render()
    policy = by_name(rendered, "NetworkPolicy", "valkey-ingress")
    deployment = by_name(rendered, "Deployment", chart_values()["valkey"]["name"])

    labels = pod_labels(deployment)
    selector = policy["spec"]["podSelector"]["matchLabels"]
    assert selector, "the valkey policy selects every pod in the namespace"
    assert selector.items() <= labels.items(), (
        f"valkey-ingress selects {selector} and the valkey pods carry {labels}, so "
        f"the policy is accepted, listed, describable and protects nothing"
    )
    assert policy_ports(policy) == {chart_values()["valkey"]["port"]}, policy_ports(
        policy
    )
    assert client_names(policy) == EXPECTED_VALKEY_CLIENTS, (
        f"valkey-ingress admits {client_names(policy)}; the consumers are "
        f"{EXPECTED_VALKEY_CLIENTS} and a client added here is a client somebody "
        f"decided to admit"
    )
    with_callers = by_name(
        adopter_render(CHART, "-f", str(REPO / "scripts" / "tests" / "fixtures" / "callers-on.yaml")),
        "NetworkPolicy",
        "valkey-ingress",
    )
    assert client_names(with_callers) == EXPECTED_VALKEY_CLIENTS_WITH_CALLERS, client_names(
        with_callers
    )


def test_the_nats_policy_selects_the_pods_the_SUBCHART_renders():
    """THE GATE THIS STEP EXISTS FOR, and the only one that crosses a chart boundary.

    `nats-ingress` is this estate's object; the pods it protects are the upstream
    chart's, labelled by the upstream chart's own helpers. Nothing keeps the two
    in step except this comparison — and the labels move with a values key an
    adopter can set (`nats.nameOverride`), so this is not a hypothetical drift.
    """
    rendered = adopter_render()
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")
    stateful_set = one(rendered, "StatefulSet")

    labels = pod_labels(stateful_set)
    selector = policy["spec"]["podSelector"]["matchLabels"]
    assert selector, "the nats policy selects every pod in the namespace"
    assert selector.items() <= labels.items(), (
        f"nats-ingress selects {selector} and the broker's pods, rendered by the "
        f"upstream chart, carry {labels} — the policy protects nothing"
    )
    assert client_names(policy) == EXPECTED_NATS_CLIENTS, client_names(policy)


def test_the_nats_policy_names_the_ports_the_SUBCHART_serves():
    """The second half of the same reference, and a policy gets this wrong silently.

    A NetworkPolicy with any ingress rule DENIES every port it does not name, so a
    policy naming only the client port cuts the monitoring endpoint the upstream
    chart's own probes use — restarting a healthy broker on the first CNI that
    enforces it. Every number is read off the upstream chart's own render rather
    than written here.

    SERVICES AND `containerPorts` BOTH, and the honest state of that widening is
    stated rather than implied. A NetworkPolicy admits traffic to the POD, and a pod
    IP is dialable whether or not a Service points at it — so the set of ports a
    policy has to name is the pod's, and a Service is the upstream chart's choice
    about how to reach them rather than a list of them.

    WHAT IT BUYS TODAY IS NOTHING, MEASURED. At 2.14.6 every listener the chart opens
    also lands on the headless Service: with `config.profiling.enabled` true the
    headless Service serves {4222, 8222, 65432} and the containers serve the same
    three, and with `service.enabled` false the headless Service survives and still
    serves both. So no values setting reachable today opens a pod port that no
    Service names, and the containerPort half adds no port to the comparison.

    IT IS STILL THE RIGHT SET TO READ. The claim "every listener also gets a Service"
    is a fact about this upstream chart at this version, not a property of
    NetworkPolicy, and it is the upstream chart's to change on any bump — silently,
    into a policy that denies a port the broker is serving. Reading the pod's own
    ports does not depend on that fact holding.

    The `nats.config.nats.port` red case below stays red either way: the containerPort
    follows that key exactly as the Service's port does, measured.
    """
    rendered = adopter_render()
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")
    served = broker_ports(rendered)
    assert served, "the render produced no broker port to read"
    assert served <= policy_ports(policy), (
        f"the broker serves {sorted(served)} and nats-ingress admits "
        f"{sorted(policy_ports(policy))}; every port the policy omits is denied"
    )


def test_the_policies_admit_from_every_source_only_where_written_down():
    """THE CENSUS THE CLIENT CENSUS CANNOT SEE, and the hole it exists to close.

    `client_names` walks `rule.get("from", [])`. A rule with NO `from` contributes
    nothing to that walk, so `client_names(policy) == EXPECTED_..._CLIENTS` passes
    unchanged over a policy admitting a port from EVERY source in the cluster. That
    is not a narrow rule read loosely — an ingress rule whose `from` is absent or
    empty matches all sources, every namespace included (ADR-0664). The two censuses
    are complementary and neither substitutes for the other: one names who is
    admitted by selector, this one names what is admitted to everybody.

    AN EQUALITY AGAINST PORTS WRITTEN DOWN, NOT A COUNT AND NOT A CEILING. A count
    passes when one from-less rule is deleted and another added on a different port.
    A ceiling passes when a from-less rule is added to a policy that had none. Only
    the equality names both the number and what each rule admits.

    BOTH EXPECTATIONS ARE EMPTY NOW, and that is the point rather than a hole.
    `nats-ingress` carried one such rule on the monitoring port until it was
    narrowed to the release namespace; the two red cases below construct the
    non-empty path and assert this census goes red on it, so the equality is still
    doing work. `test_the_monitoring_rule_admits_this_namespace_and_no_other` is
    the other half: this case says no rule admits everybody, that one says which
    single namespace the monitoring rule does admit.
    """
    rendered = adopter_render()
    for name, expected in EXPECTED_ALLOW_ALL_PORTS.items():
        policy = by_name(rendered, "NetworkPolicy", name)
        rules = from_less_rules(policy)

        unbounded = [rule for rule in rules if not rule.get("ports")]
        assert not unbounded, (
            f"{name} carries {len(unbounded)} ingress rule(s) naming NEITHER a source "
            f"nor a port, and each admits every port from every source: {unbounded}"
        )
        admitted = {port["port"] for rule in rules for port in rule["ports"]}
        assert admitted == expected, (
            f"{name} carries {len(rules)} ingress rule(s) with no `from`, admitting "
            f"{sorted(admitted)} from ALL SOURCES — every namespace, not merely this "
            f"one; {sorted(expected)} is what was written down. A rule with no `from` "
            f"contributes nothing to `client_names`, so the client census above passes "
            f"over it in silence and this is the only case that sees it"
        )


def test_a_from_less_rule_added_to_a_policy_reddens_the_allow_all_census(tmp_path):
    """The red case, and it DEMONSTRATES the blindness as well as closing it.

    One from-less rule is added to `valkey-ingress`, which today carries none. The
    first assertion is the point of the whole case: `client_names` is UNCHANGED, so
    the client census keeps reporting the one consumer it expects while the policy
    admits a port from every source in the cluster. The second is this file's new
    census going red on that same render.
    """
    copy = chart_with(
        tmp_path,
        "templates/ingress-policies.yaml",
        lambda text: text.replace(
            "          port: {{ .Values.valkey.port | int }}\n",
            "          port: {{ .Values.valkey.port | int }}\n"
            "    - ports:\n"
            "        - protocol: TCP\n"
            "          port: 9121\n",
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    policy = by_name(rendered, "NetworkPolicy", "valkey-ingress")

    assert client_names(policy) == EXPECTED_VALKEY_CLIENTS, (
        f"the added rule moved the client census to {client_names(policy)}, so this "
        f"case is no longer demonstrating the blindness it exists to demonstrate"
    )
    admitted = {
        port["port"] for rule in from_less_rules(policy) for port in rule["ports"]
    }
    assert admitted == {9121}, admitted
    assert admitted != EXPECTED_ALLOW_ALL_PORTS["valkey-ingress"], (
        "a from-less rule was added to valkey-ingress and the census above would "
        "still have passed, so it sees no more than `client_names` does"
    )


def test_a_from_less_rule_written_as_an_empty_list_is_seen_too(tmp_path):
    """The predicate's own red case: `from: []` is the SAME allow-all as no `from`.

    A gate written `"from" not in rule` passes this render and reports a policy with
    no allow-all rule, because the KEY is present. ADR-0664 measured that the API
    server treats the two identically, and the empty-list shape is the one a values
    override or a `range` over an empty list produces.
    """
    copy = chart_with(
        tmp_path,
        "templates/ingress-policies.yaml",
        lambda text: text.replace(
            "          port: {{ .Values.valkey.port | int }}\n",
            "          port: {{ .Values.valkey.port | int }}\n"
            "    - from: []\n"
            "      ports:\n"
            "        - protocol: TCP\n"
            "          port: 9121\n",
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    policy = by_name(rendered, "NetworkPolicy", "valkey-ingress")

    seen = from_less_rules(policy)
    assert len(seen) == 1, (
        f"valkey-ingress carries a rule with `from: []` and `from_less_rules` "
        f"returned {seen} — a predicate keyed on the missing KEY rather than on the "
        f"missing VALUE reports this allow-all as a narrow rule, which is the "
        f"measurement ADR-0664 exists to stop being re-derived wrongly"
    )
    assert seen[0]["from"] == [], seen[0]
    assert client_names(policy) == EXPECTED_VALKEY_CLIENTS, client_names(policy)


def assert_monitoring_rule_admits_only(rules: list[dict], namespace: str) -> None:
    """The monitoring gate's whole assertion, factored so a red case can call it.

    IT TAKES THE RULES RATHER THAN THE POLICY, and that is what makes the second
    red case below possible: the case hands this an EMPTY list — the shape a
    selector lookup that found nothing produces — and demands it still go red. A
    gate written inline as `for rule in rules_admitting(...)` could not be tested
    that way, and would pass over an empty list in silence.
    """
    assert len(rules) == 1, (
        f"expected exactly ONE ingress rule naming port {MONITORING_PORT}, found "
        f"{len(rules)}: {rules}. Zero means the monitoring port is DENIED to "
        f"everything and the broker's own probes with it; more than one is an OR, "
        f"so a second rule widens what is admitted while the first still reads "
        f"correctly"
    )
    peers = rules[0]["from"]
    assert len(peers) == 1, (
        f"the monitoring rule names {len(peers)} peers and each is an OR with the "
        f"others, so any one of them admits traffic on its own: {peers}"
    )
    assert set(peers[0]) == {"namespaceSelector"}, (
        f"the monitoring rule's peer carries {sorted(peers[0])}; a `podSelector` "
        f"beside the `namespaceSelector` NARROWS this peer to named pods, and an "
        f"`ipBlock` in a peer of its own WIDENS it to a CIDR — neither is what "
        f"'the release namespace, all of it, and nothing else' means"
    )
    assert peers[0]["namespaceSelector"]["matchLabels"] == {
        NAMESPACE_LABEL: namespace
    }, (
        f"the monitoring rule selects namespaces by "
        f"{peers[0]['namespaceSelector']['matchLabels']}; the release namespace is "
        f"{namespace!r} and `{NAMESPACE_LABEL}` is the label kube-apiserver sets on "
        f"every Namespace, so any other key here selects on a label nothing "
        f"guarantees exists"
    )


def test_the_monitoring_rule_admits_this_namespace_and_no_other():
    """THE MONITORING PORT IS SCOPED TO THE RELEASE NAMESPACE, and to which one.

    The census above says no rule admits everybody. That is not the same claim as
    this one: a rule could name a `from` and still admit a namespace nobody meant,
    or admit every namespace by selecting on a label they all carry. This case
    reads the selector's VALUE back.

    THE NAMESPACE IS A SENTINEL, PASSED IN AND READ BACK OUT. `--namespace
    sentinel-namespace-1999` is a value the template could not plausibly contain,
    so a template that hardcoded `yadgar` — or any other real namespace — fails
    here instead of agreeing with a fixture that had copied it. That is this
    estate's certifying-fixture antipattern, met head on.

    WHY THE RULE IS SAFE TO NARROW AT ALL, in one line, with the argument in
    `templates/ingress-policies.yaml`: all three of the broker's probes are
    `httpGet` on this port, they originate from the NODE, and node-sourced traffic
    is exempt from pod-selector ingress rules (ADR-0592) on a CNI whose enforcement
    is independently proven (ADR-0688).
    """
    rendered = adopter_render(CHART, "--namespace", SENTINEL_NAMESPACE)
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")
    rules = policy["spec"]["ingress"]
    admitting = rules_admitting(policy, MONITORING_PORT)

    # THE DENOMINATOR, PRINTED. A reference assertion reports what it examined, so
    # a render that quietly stopped producing rules is visible in the output rather
    # than only in a passing count.
    print(
        f"[monitoring-rule gate] nats-ingress: {len(rules)} ingress rule(s) "
        f"examined, {len(admitting)} naming port {MONITORING_PORT}, "
        f"{len(from_less_rules(policy))} naming no source at all; "
        f"ports admitted overall: {sorted(policy_ports(policy))}"
    )

    assert admitting and admitting[0] not in from_less_rules(policy), (
        f"the rule admitting port {MONITORING_PORT} names NO source, so it admits "
        f"every pod in every namespace (ADR-0664). `from_less_rules` is the "
        f"hardened predicate for that and it sees `from: []` as well as a missing "
        f"key, which is the shape a `range` over an empty list produces"
    )
    assert_monitoring_rule_admits_only(admitting, SENTINEL_NAMESPACE)


def test_the_monitoring_rule_losing_its_from_reddens_the_new_gate(tmp_path):
    """THE CONSTRUCTED RED CASE, and it rebuilds exactly the state `main` shipped.

    The `from` block is cut out of the monitoring rule, leaving `- ports:` — which
    is the rule this file carried before the narrowing, character for character.
    Both gates must go red on it: the new one above, and the allow-all census,
    whose `nats-ingress` expectation is now `set()`.
    """
    copy = chart_with(
        tmp_path, "templates/ingress-policies.yaml", without_the_monitoring_from
    )
    rendered = render(
        copy,
        *api_version_arguments(),
        "-f",
        str(ADOPTER_VALUES),
        "--namespace",
        SENTINEL_NAMESPACE,
    )
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")

    admitting = rules_admitting(policy, MONITORING_PORT)
    assert len(admitting) == 1, admitting
    assert admitting[0] in from_less_rules(policy), (
        "the red case cut the `from` out of the monitoring rule and "
        "`from_less_rules` did not see the result, so it is constructing nothing"
    )

    # The new gate goes red, and the message is asserted rather than the exception
    # alone — a gate that reddened for the WRONG reason would pass a bare check.
    try:
        assert_monitoring_rule_admits_only(admitting, SENTINEL_NAMESPACE)
    except (AssertionError, KeyError) as failure:
        assert isinstance(failure, KeyError) and failure.args[0] == "from", (
            f"expected the gate to fail reaching the absent `from`, got {failure!r}"
        )
    else:
        raise AssertionError(
            "the monitoring rule lost its `from` and the gate passed, so the gate "
            "does not check that the rule names a source at all"
        )

    # And the census that owns "admits everybody" goes red on the same render.
    admitted = {
        port["port"] for rule in from_less_rules(policy) for port in rule["ports"]
    }
    assert admitted == {MONITORING_PORT}, admitted
    assert admitted != EXPECTED_ALLOW_ALL_PORTS["nats-ingress"], (
        "the monitoring rule was returned to admitting every source and the "
        "allow-all census would still have passed"
    )


def test_the_monitoring_gate_reddens_when_its_own_lookup_finds_nothing():
    """THE GATE'S OWN RED CASE: a census that examines nothing must not pass.

    This mutates the TEST rather than the chart. `assert_monitoring_rule_admits_only`
    is handed the empty list — precisely what `rules_admitting` returns if the port
    constant is wrong, if the rule is deleted outright, or if the render stops
    producing the policy — and must go red rather than finding no counter-example
    among zero rules and reporting a pass.

    This estate has shipped the vacuous-census defect four times. Asserting the
    COUNT before reading the rule is what closes it, and this case is what proves
    the count assertion is actually there.
    """
    rendered = adopter_render(CHART, "--namespace", SENTINEL_NAMESPACE)
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")

    # The lookup that finds nothing is a REAL one: no rule names this port.
    absent = rules_admitting(policy, 9999)
    assert absent == [], f"9999 was expected to name no rule, got {absent}"

    try:
        assert_monitoring_rule_admits_only(absent, SENTINEL_NAMESPACE)
    except AssertionError as failure:
        assert "expected exactly ONE ingress rule" in str(failure), (
            f"the gate reddened on an empty lookup for the wrong reason: {failure}"
        )
    else:
        raise AssertionError(
            "the monitoring gate passed over an EMPTY rule list, so it asserts a "
            "property of every rule it found while finding none — the vacuous "
            "census this suite exists to not ship"
        )


def test_a_moved_subchart_label_reddens_the_nats_policy_gate(tmp_path):
    """The red case, and it is a VALUES flip against the UPSTREAM chart.

    `nats.nameOverride` moves `app.kubernetes.io/name` on the broker's pods
    without touching one line of this chart. That is precisely the drift the gate
    is for, and it proves the gate reads the subchart's real output rather than
    this chart's idea of it.
    """
    values = overrides(tmp_path / "renamed.yaml", "nats:\n  nameOverride: brokerx\n")
    rendered = adopter_render(CHART, "-f", str(values))
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")
    stateful_set = one(rendered, "StatefulSet")
    selector = policy["spec"]["podSelector"]["matchLabels"]
    assert not selector.items() <= pod_labels(stateful_set).items(), (
        "the broker's pod labels were moved by a values key and the policy's "
        "selector followed them, so this red case is testing nothing"
    )


def test_a_moved_subchart_port_reddens_the_nats_policy_gate(tmp_path):
    """The port half's red case, also a values flip against the upstream chart."""
    values = overrides(
        tmp_path / "moved-port.yaml", "nats:\n  config:\n    nats:\n      port: 4333\n"
    )
    rendered = adopter_render(CHART, "-f", str(values))
    policy = by_name(rendered, "NetworkPolicy", "nats-ingress")
    served = broker_ports(rendered)
    assert not served <= policy_ports(policy), (
        "the broker's client port moved and the policy's port list followed it, "
        "so this red case is testing nothing"
    )


def test_the_render_carries_the_policies_it_counts():
    rendered = adopter_render()
    policies = of_kind(rendered, "NetworkPolicy")
    assert len(policies) == EXPECTED_INGRESS_POLICIES, (
        f"expected {EXPECTED_INGRESS_POLICIES} ingress policies, found "
        f"{len(policies)}: {[document['metadata']['name'] for document in policies]}"
    )
    assert sorted(document["metadata"]["name"] for document in policies) == [
        "nats-ingress",
        "valkey-ingress",
    ]


def test_each_policy_follows_the_toggle_that_renders_what_it_protects(tmp_path):
    """A policy outliving its workload protects nothing and reads as a control.

    Each of the two is checked on its own, so the failure names which toggle left
    its policy standing.
    """
    for toggle, policy_name, survivor in (
        ("valkey", "valkey-ingress", "nats-ingress"),
        ("nats", "nats-ingress", "valkey-ingress"),
    ):
        values = overrides(
            tmp_path / f"{toggle}-off.yaml", f"{toggle}:\n  create: false\n"
        )
        rendered = adopter_render(CHART, "-f", str(values))
        names = [
            document["metadata"]["name"] for document in of_kind(rendered, "NetworkPolicy")
        ]
        assert policy_name not in names, (
            f"{toggle}.create is false and {policy_name} rendered anyway, so the "
            f"policy outlives the workload it selects"
        )
        assert survivor in names, (
            f"{toggle}.create false also removed {survivor}, so the toggle reaches "
            f"a policy that is not its own"
        )


# ── THE RENDER CHECK'S GROUP, AND THE TWO GROUPS IT IS NOT ───────────────────


def test_the_render_check_names_the_group_the_values_file_records():
    """ONE SOURCE FOR THE OPERATOR STRING, asserted across the two files that hold it.

    The plan requires the group-and-version string to be READ OFF the operator and
    RECORDED IN THE VALUES FILE beside the check that uses it, so an operator
    upgrade that moved the version turns the check red rather than silently
    weakening it. The check itself must pass a LITERAL — `test_render_checks.py`
    reads the invocation's arguments off the template — so the string exists in
    two places and this is the gate that keeps them one.
    """
    from test_render_checks import declared_checks

    recorded = chart_values()["gatewayListener"]["envoyGateway"]["apiVersion"]
    declared = declared_checks(CHART)
    assert recorded in declared, (
        f"values.yaml records {recorded} as Envoy Gateway's group and the chart's "
        f"checks ask for {sorted(declared)}; the two disagree, so the recorded "
        f"string is documentation rather than the thing under test"
    )
    assert declared[recorded] == "Envoy Gateway", declared[recorded]


def test_the_check_is_not_written_against_the_upstream_gateway_api():
    """THE TRAP THIS CHECK EXISTS TO AVOID, asserted rather than commented.

    `gateway.networking.k8s.io/v1` is the UPSTREAM Gateway API — a specification
    that Istio and every other implementation registers. A check written against
    it is green on a cluster carrying those CRDs with no Envoy Gateway anywhere,
    which is exactly the adopter state the check exists to refuse. The same
    cluster serves all three groups, so the wrong one is a plausible edit rather
    than an unlikely one.
    """
    from test_render_checks import declared_checks

    declared = declared_checks(CHART)
    for group in UPSTREAM_GATEWAY_API_GROUPS:
        assert group not in declared, (
            f"a render check asks for {group}, which is the Gateway API "
            f"specification rather than Envoy Gateway — it is satisfied by the "
            f"upstream CRDs alone and names no operator"
        )
    assert any(
        group.startswith("gateway.envoyproxy.io/") for group in declared
    ), sorted(declared)


def test_the_gateway_listener_renders_a_kind_from_the_checked_group():
    """The check guards SEVERAL kinds behind one toggle, and one of them is its own.

    `gateway.networking.k8s.io` kinds render here too and are deliberately NOT
    checked: that group names a specification, not an operator. What makes the one
    check legitimate is that the toggle also renders an EnvoyProxy, whose group no
    other implementation registers.
    """
    rendered = adopter_render()
    envoy_proxy = one(rendered, "EnvoyProxy")
    recorded = chart_values()["gatewayListener"]["envoyGateway"]["apiVersion"]
    assert envoy_proxy["apiVersion"] == recorded, (
        f"the EnvoyProxy renders as {envoy_proxy['apiVersion']} and the check asks "
        f"for {recorded}, so the check guards a group nothing in this render uses"
    )


# ── THE DEPENDENCY, AND THE TARBALL THAT MUST CARRY IT ───────────────────────


def declared_dependencies(chart: Path) -> list[str]:
    """Every dependency the chart declares, by name. PURE."""
    manifest = yaml.safe_load((chart / "Chart.yaml").read_text())
    return sorted(
        dependency["name"] for dependency in manifest.get("dependencies", [])
    )


def declared_conditions(chart: Path) -> dict[str, str]:
    """Every dependency's `condition:`, by name. PURE."""
    manifest = yaml.safe_load((chart / "Chart.yaml").read_text())
    return {d["name"]: d.get("condition", "") for d in manifest.get("dependencies", [])}


def vendored_members(archive: Path) -> list[str]:
    """Every `<top>/charts/<name>/Chart.yaml` member of a packaged chart. PURE."""
    with tarfile.open(archive) as tarball:
        return sorted(
            name
            for name in tarball.getnames()
            if name.count("/") == 3
            and name.endswith("/Chart.yaml")
            and "/charts/" in name
        )


def vendoring_failures(declared: list[str], members: list[str]) -> list[str]:
    """How a packaged chart's vendored subcharts disagree with what it declares. PURE."""
    vendored = sorted(name.split("/charts/")[1].split("/")[0] for name in members)
    failures = []
    if len(vendored) != len(declared):
        failures.append(
            f"expected {len(declared)} vendored subchart Chart.yaml members, found "
            f"{len(vendored)}: declared {declared}, vendored {vendored}"
        )
    if vendored != declared:
        failures.append(f"declared {declared}, vendored {vendored}")
    return failures


def test_the_chart_declares_the_dependencies_this_suite_expects():
    declared = declared_dependencies(CHART)
    assert len(declared) == EXPECTED_DECLARED_DEPENDENCIES, declared
    assert declared == [
        "argo-cd",
        "cert-manager",
        "cloudnative-pg",
        "gateway-helm",
        "keda",
        "mariadb-operator",
        "nats",
        "prometheus",
    ], declared


def test_the_chart_declares_the_condition_this_suite_expects_for_each_dependency():
    """The two-path `condition:` mechanism, given ZERO coverage until this gate.

    ORDER IS THE WHOLE MECHANISM, and this is why it is asserted rather than
    merely counted. Helm evaluates only the FIRST VALID path in a
    comma-separated `condition:` and ignores the rest — so
    `operators.<op>.create,operators.create` gives the per-operator sub-key
    precedence over the register key `operators.create` ONLY because that
    sub-key is written first. Every dependency here passed
    `test_the_chart_declares_the_dependencies_this_suite_expects` above while
    carrying another dependency's `condition:` outright — that test reads
    names, never conditions — and a chart in that state renders the wrong
    operator for an adopter's per-operator override while 154 unrelated tests
    stay green.

    THE FAILURE THIS GATE CATCHES, NAMED. With `cert-manager`'s and
    `argo-cd`'s conditions transposed, an adopter who sets
    `operators.certManager.create=true` (with `operators.create=false`) gets
    Argo CD — 53 objects — where they asked for cert-manager — 50.

    THE RED CASE IS MANUAL, AND SAID SO PLAINLY. Transposing the two
    `condition:` lines in `chart/Chart.yaml` by hand and rerunning this
    assertion was reproduced on 2026-09-25; the assertion above goes red on
    that edit, naming both `cert-manager` and `argo-cd`. There is no second,
    automated test constructing that transposition — this docstring is the
    only place the red case is recorded.
    """
    assert declared_conditions(CHART) == EXPECTED_DECLARED_CONDITIONS, declared_conditions(
        CHART
    )


def test_the_package_carries_every_declared_subchart(tmp_path):
    """THE TARBALL CLAIM, PROVED RATHER THAN ASSUMED.

    `helm install` does NOT resolve dependencies — it expects a self-contained
    package — so an adopter with zero helm repositories configured gets a broker
    only if `helm package -u` vendored the HTTP-sourced chart into the artifact.
    This estate had never published a chart with a non-yadgarhq dependency before,
    so the claim had no evidence behind it.
    """
    staged = tmp_path / "chart"
    shutil.copytree(CHART, staged, ignore=shutil.ignore_patterns("charts"))
    packaged = helm("package", "-u", str(staged), "--destination", str(tmp_path))
    assert packaged.returncode == 0, packaged.stderr

    (archive,) = sorted(tmp_path.glob("platform-*.tgz"))
    members = vendored_members(archive)
    failures = vendoring_failures(declared_dependencies(CHART), members)
    assert failures == [], "\n".join(failures)
    assert "platform/charts/nats/Chart.yaml" in members, members


def test_the_package_carries_no_ci_input(tmp_path):
    """`chart/ci/` is CI input, not chart content (ADR-0806, yaadgaar 169).

    helm never renders `ci/`, but without a `.helmignore` it ships inside every
    published tarball, and the CI-only `operators.create: true` file then reads
    like an adopter-facing values file. Every consumer reads `ci/` from git.
    Packaged from the already-built `chart/charts/`, so this needs no network.
    """
    staged = tmp_path / "chart"
    shutil.copytree(CHART, staged)
    packaged = helm("package", str(staged), "--destination", str(tmp_path))
    assert packaged.returncode == 0, packaged.stderr
    (archive,) = sorted(tmp_path.glob("platform-*.tgz"))
    with tarfile.open(archive) as tar:
        members = tar.getnames()
    shipped = [member for member in members if member.startswith("platform/ci/")]
    assert shipped == [], shipped
    # THE TRIPWIRE: the ignore must not have taken the vendored subcharts or the
    # templates with it, or this passes on a tarball that ships nothing.
    assert "platform/templates/render-checks.yaml" in members, members[:20]
    assert any(member.startswith("platform/charts/nats") for member in members), members[:20]


def test_a_declared_dependency_that_is_not_vendored_is_named():
    """The vendoring gate's red case, constructed rather than packaged.

    PURE INPUTS, so the red case needs no network and cannot be the flaky half of
    this pair. What it proves is that the comparison NAMES the missing subchart —
    a gate reporting "counts differ" and not which one is the gate a reader cannot
    act on.
    """
    failures = vendoring_failures(
        ["nats", "valkey"], ["platform/charts/nats/Chart.yaml"]
    )
    message = "\n".join(failures)
    assert failures, "a declared dependency was not vendored and the gate said nothing"
    assert "expected 2 vendored subchart Chart.yaml members, found 1" in message
    assert "valkey" in message, message


def test_the_valkey_render_carries_the_objects_it_counts():
    """The denominator for the cache, asserted rather than assumed.

    Separate from the reference gates above on purpose: those compare a selector
    with a pod template and would still hold over a render carrying two
    Deployments and two Services, and a second cache is not a thing this chart may
    grow quietly.
    """
    rendered = adopter_render()
    name = chart_values()["valkey"]["name"]
    found = [
        document
        for document in rendered
        if document["metadata"]["name"] == name
        and document["kind"] in ("Deployment", "Service")
    ]
    assert len(found) == EXPECTED_VALKEY_OBJECTS, (
        f"expected {EXPECTED_VALKEY_OBJECTS} valkey objects, found {len(found)}: "
        f"{[document['kind'] for document in found]}"
    )


def test_a_moved_valkey_pod_label_reddens_the_policy_and_service_gates(tmp_path):
    """The cache's own red case, and it is a TEMPLATE edit by construction.

    The Service's selector, the policy's selector and the pod template's labels all
    read ONE values key, which is what makes them agree under every values file an
    adopter can write — so no values flip can separate them, and a gate whose only
    red case were a values flip would be asserting nothing here. What CAN separate
    them is an edit to one of the three templates, which is exactly the change a
    reader relabelling the workload would make. Both gates must see it.
    """
    copy = chart_with(
        tmp_path,
        "templates/valkey.yaml",
        lambda text: text.replace(
            '    metadata:\n      labels:\n        {{- dict "app.kubernetes.io/name" $valkey.name | toYaml | nindent 8 }}',
            "    metadata:\n      labels:\n        app.kubernetes.io/name: relabelled",
            1,
        ),
    )
    rendered = render(copy, *api_version_arguments(), "-f", str(ADOPTER_VALUES))
    name = chart_values()["valkey"]["name"]
    deployment = by_name(rendered, "Deployment", name)
    labels = pod_labels(deployment)

    service = by_name(rendered, "Service", name)
    assert not service["spec"]["selector"].items() <= labels.items(), (
        "the pod labels were moved and the Service's selector followed them, so "
        "this red case is testing nothing"
    )
    policy = by_name(rendered, "NetworkPolicy", "valkey-ingress")
    assert not policy["spec"]["podSelector"]["matchLabels"].items() <= labels.items(), (
        "the pod labels were moved and the policy's selector followed them, so "
        "this red case is testing nothing"
    )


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


# ── THE EDGE DATA PLANE'S SCHEDULING AND SERVICE SHAPE (ADR-0809) ────────────
# THE FOUR EDGE OBJECTS `yadgarhq/deploy` STILL OWNS, COPIED VERBATIM from its
# `infra/tls/` at c1a0d30a96c8444a96758bd31825c6dd5121f00a (deploy#68). ADR-0809
# lets that organisation retire its copies only once THIS chart, given its values,
# renders each of the four FIELD-EQUAL to them — so the fixtures are deploy's own
# files, not a restatement of what this chart happens to render.
DEPLOY_EDGE = Path(__file__).resolve().parent / "fixtures" / "deploy-edge"

# THE ONE FIELD DEPLOY'S COPIES CARRY THAT THIS CHART MUST NOT.
# `metadata.namespace` is supplied by the release, and must stay absent here —
# `gateway-listener.yaml` says why. `argocd.argoproj.io/sync-options:
# Prune=false` used to be stripped here too, as deploy#68's own handover guard
# on the copies being retired rather than a property of the objects. ADR-0851
# makes it exactly that property, on the chart's own render as well as on
# deploy's copies — so it is no longer stripped, and the equality below now
# asserts the two annotations agree rather than ignoring the field.
DEPLOY_ONLY_METADATA = ("namespace",)

# THIS ORGANISATION'S VALUES FOR THE FOUR OBJECTS, as its parent chart's
# `platform:` block will state them at handover. The issuer is EXPLICIT: with
# `internalCA.create` on, an empty `issuerRef` falls back to the internal CA and
# would reissue the edge leaf from a root no client trusts (ADR-0809).
ORGANISATION_EDGE_VALUES = """\
edgeTLS:
  create: true
  issuerRef:
    name: yadgar-dev-ca
    kind: ClusterIssuer
gatewayListener:
  create: true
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

# THE ENVOYPROXY `main` RENDERED FROM `example/values.yaml` BEFORE ADR-0809, parsed.
# A LITERAL, so the default path is pinned to what shipped rather than to whatever
# the template renders now. The keys ADR-0809 adds must leave this unchanged when
# they are unset. `metadata.annotations` is the one exception: ADR-0851 adds the
# `Prune=false` sync-option unconditionally, so it is stated here too rather than
# recorded as a property ADR-0809's keys could still leave unset.
PRE_ADR_0809_ENVOYPROXY = {
    "apiVersion": "gateway.envoyproxy.io/v1alpha1",
    "kind": "EnvoyProxy",
    "metadata": {
        "name": "edge",
        "annotations": {"argocd.argoproj.io/sync-options": "Prune=false"},
    },
    "spec": {
        "provider": {
            "type": "Kubernetes",
            "kubernetes": {
                "envoyDeployment": {"replicas": 2},
                "envoyService": {"type": "LoadBalancer"},
            },
        }
    },
}


def deploy_edge_copy(name: str) -> dict:
    """One of deploy's edge objects, less the metadata only deploy's copy carries."""
    document = yaml.safe_load((DEPLOY_EDGE / f"{name}.yaml").read_text())
    for key in DEPLOY_ONLY_METADATA:
        document["metadata"].pop(key, None)
    return document


def leaves(node, path: str = "") -> set[tuple[str, str]]:
    """Every scalar in `node` as (dotted path, repr). PURE.

    LEAVES, NOT A DICT COMPARISON, so a failure NAMES the field. Dropping the pinned
    nodePort from a dict comparison reports `envoyService` as unequal and never says
    `nodePort`; the leaf sets differ on exactly the path that moved.
    """
    if isinstance(node, dict):
        if not node:
            return {(path, "{}")}
        return {
            leaf
            for key, value in node.items()
            for leaf in leaves(value, f"{path}.{key}" if path else str(key))
        }
    if isinstance(node, list):
        if not node:
            return {(path, "[]")}
        return {
            leaf
            for index, value in enumerate(node)
            for leaf in leaves(value, f"{path}[{index}]")
        }
    return {(path, repr(node))}


def field_differences(rendered: dict, expected: dict) -> list[str]:
    """What the render lacks and what it adds, by path. Empty means field-equal. PURE."""
    got, want = leaves(rendered), leaves(expected)
    return [f"missing {path} = {value}" for path, value in sorted(want - got)] + [
        f"unexpected {path} = {value}" for path, value in sorted(got - want)
    ]


def organisation_render(tmp_path: Path, extra: str = "") -> list[dict]:
    overlay = overrides(
        tmp_path / "organisation-edge.yaml", ORGANISATION_EDGE_VALUES + extra
    )
    return adopter_render(CHART, "-f", str(overlay))


def test_unset_scheduling_keys_render_the_envoyproxy_main_shipped():
    """THE DEFAULT PATH IS UNCHANGED, which is ADR-0809's own condition.

    `example/values.yaml` sets none of the new keys, so its EnvoyProxy must be the
    object `main` rendered before them — and `pod`, `patch` and
    `externalTrafficPolicy` must be ABSENT, not present and empty: an empty `pod: {}`
    or a patch with no ports is a field Argo diffs against the live object.
    """
    envoy_proxy = one(adopter_render(), "EnvoyProxy")
    assert envoy_proxy == PRE_ADR_0809_ENVOYPROXY, field_differences(
        envoy_proxy, PRE_ADR_0809_ENVOYPROXY
    )
    kubernetes = envoy_proxy["spec"]["provider"]["kubernetes"]
    assert "pod" not in kubernetes["envoyDeployment"]
    assert set(kubernetes["envoyService"]) == {"type"}


def test_the_organisations_envoyproxy_is_field_equal_to_deploys_copy(tmp_path):
    """THE HANDOVER GATE FOR THE OBJECT ADR-0809 EXTENDS."""
    envoy_proxy = one(organisation_render(tmp_path), "EnvoyProxy")
    differences = field_differences(envoy_proxy, deploy_edge_copy("envoyproxy"))
    assert not differences, (
        "the EnvoyProxy this chart renders with the organisation's values is not "
        f"field-equal to deploy's infra/tls/envoyproxy.yaml: {differences}"
    )


def test_a_dropped_nodeport_reddens_the_handover_gate_naming_it(tmp_path):
    """RED CASE: the organisation's values without `httpsNodePort`.

    An unpinned nodePort is allocated at random and kind's host mapping stops
    pointing at anything — a cluster that looks correct and answers nothing. The
    gate must fail and must say `nodePort`.
    """
    overlay = ORGANISATION_EDGE_VALUES.replace("    httpsNodePort: 30443\n", "")
    assert overlay != ORGANISATION_EDGE_VALUES, "the red case's edit matched nothing"
    rendered = adopter_render(
        CHART, "-f", str(overrides(tmp_path / "no-nodeport.yaml", overlay))
    )
    differences = field_differences(
        one(rendered, "EnvoyProxy"), deploy_edge_copy("envoyproxy")
    )
    assert any("nodePort" in line for line in differences), differences


def test_missing_tolerations_redden_the_handover_gate_naming_them(tmp_path):
    """RED CASE: the organisation's values without the control-plane toleration.

    kind taints its control-plane node, so a nodeSelector with no toleration leaves
    both Envoy pods Pending. The gate must fail and must say `tolerations`.
    """
    overlay = ORGANISATION_EDGE_VALUES.split("      tolerations:\n")[0]
    assert overlay != ORGANISATION_EDGE_VALUES, "the red case's edit matched nothing"
    rendered = adopter_render(
        CHART, "-f", str(overrides(tmp_path / "no-tolerations.yaml", overlay))
    )
    differences = field_differences(
        one(rendered, "EnvoyProxy"), deploy_edge_copy("envoyproxy")
    )
    assert any("tolerations" in line for line in differences), differences


def test_the_pinned_nodeport_patches_the_port_the_listener_serves(tmp_path):
    """A REFERENCE, NOT A LITERAL. The StrategicMerge merge key for a Service's
    ports is the port NUMBER, so the patch's `port` must be the Gateway listener's
    port — a patch on any other number adds a second port and pins nothing."""
    rendered = organisation_render(tmp_path)
    listener_ports = {
        listener["port"] for listener in one(rendered, "Gateway")["spec"]["listeners"]
    }
    patch = one(rendered, "EnvoyProxy")["spec"]["provider"]["kubernetes"][
        "envoyService"
    ]["patch"]
    assert patch["type"] == "StrategicMerge"
    patched_ports = {entry["port"] for entry in patch["value"]["spec"]["ports"]}
    assert patched_ports == listener_ports == {443}, (patched_ports, listener_ports)


def test_the_other_three_edge_objects_are_field_equal_to_deploys_copies(tmp_path):
    """THE REST OF THE HANDOVER: Gateway, GatewayClass and Certificate.

    ADR-0809 hands the edge over only when all four render field-equal. These three
    needed no new key; the issuer is the one value the organisation must state.
    """
    rendered = organisation_render(tmp_path)
    for kind, name in (
        ("Gateway", "gateway"),
        ("GatewayClass", "gatewayclass"),
        ("Certificate", "certificate"),
    ):
        expected = deploy_edge_copy(name)
        differences = field_differences(
            by_name(rendered, kind, expected["metadata"]["name"]), expected
        )
        assert not differences, (
            f"{kind} is not field-equal to deploy's infra/tls/{name}.yaml: {differences}"
        )


# ── AUDIT AU3: WITH THE BROKER OFF, THE AUDIT ACCOUNT RENDERS NOWHERE ─────────
# `plans/the-audit-module.md` § AU3: "Given the render with `nats.create: false`,
# then nothing changes from the base." The broker, its ConfigMap and
# `nats-ingress` leave the render, and the bootstrap Job mints `nats-auth-audit`
# only while the broker is on, so no object names the audit ACCOUNT.
#
# THE THREE AUDIT LEAVES ARE THE ONE EXCEPTION, and they are named, not
# filtered by kind (audit P7, yaadgaar #840). `audit-db-tls`, `audit-tls` and
# `audit-client-tls` are TLS identities for the `audit` and `audit-db` modules.
# They follow `certificates.create`, not `nats.create`, so they stay when the
# broker leaves. The census below must find exactly these three and nothing
# else, so any other object that names `audit` still reddens it.
AUDIT_LEAVES = ["Certificate/audit-client-tls", "Certificate/audit-db-tls", "Certificate/audit-tls"]


def audit_mentions(rendered: list[dict]) -> list[str]:
    """`kind/name` of every rendered object whose text names `audit`. PURE."""
    return sorted(
        f"{document['kind']}/{document['metadata']['name']}"
        for document in rendered
        if "audit" in yaml.safe_dump(document).lower()
    )


def test_with_the_broker_off_no_object_names_the_audit_account(tmp_path):
    values = overrides(tmp_path / "nats-off.yaml", "nats:\n  create: false\n")
    assert audit_mentions(adopter_render(CHART, "-f", str(values))) == AUDIT_LEAVES


def test_with_the_broker_on_the_audit_account_reaches_the_broker_objects():
    """The companion: the census above is not passing because it reads nothing."""
    mentions = audit_mentions(adopter_render())
    for expected in ("ConfigMap/nats-config", "StatefulSet/nats", "NetworkPolicy/nats-ingress", "Job/bootstrap-secrets"):
        assert expected in mentions, mentions
