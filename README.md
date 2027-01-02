# yadgar/platform

The shared platform layer of a yadgar installation, as a Helm chart with no binary (ADR-0752).

A bare cluster with the third-party operators already installed should become a running yadgar estate by helm alone. Until now the platform layer — the internal certificate authority and the leaves it issues, the edge leaf a different authority issues, the databases, the broker, the cache, the Gateway listener and the bootstrap Jobs — existed only as `yadgarhq/deploy`'s own Argo manifests, so an adopter got none of it and would have to write their own. This repository is where that layer becomes something an adopter renders from the same published artifact this organisation does.

**It renders NOTHING by default.** Every object sits behind a `create` toggle that defaults to false, so `helm template platform chart` on a bare cluster produces an empty render and needs no CRD at all. An adopter turns on what they want; this organisation keeps its `deploy` copies and turns nothing on.

## What is here today

The certificate half of the layer, and the Jobs that mint the credentials nothing outside the installation can supply.

| object set                                                                                                                                                                       | toggle                   | default |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | ------- |
| Issuer `yadgar-internal-selfsign`, Certificate `yadgar-internal-ca` (`isCA`, ten years), Issuer `yadgar-internal-ca`                                                             | `internalCA.create`      | `false` |
| The forty-three internal leaf Certificates, each carrying its own `renewBefore`                                                                                                  | `certificates.create`    | `false` |
| The edge Certificate, whose issuer is an authority this chart does not own                                                                                                       | `edgeTLS.create`         | `false` |
| Jobs `bootstrap-secrets` and `admin-bootstrap-token`, and the ServiceAccount, Role and RoleBinding they share                                                                    | `bootstrap.create`       | `false` |
| GatewayClass `eg`, Gateway `edge`, its EnvoyProxy, BackendTrafficPolicy `edge-upstream-idle` (ADR-1016) and ClientTrafficPolicy `edge-request-headers` (yaadgaar #218, ADR-1022) | `gatewayListener.create` | `false` |
| The Valkey Deployment and Service, and the `valkey-ingress` NetworkPolicy                                                                                                        | `valkey.create`          | `false` |
| The upstream `nats` chart as a DEPENDENCY, and the `nats-ingress` NetworkPolicy this chart renders itself                                                                        | `nats.create`            | `false` |

**Prometheus installs with the operators (ADR-0820).** The upstream `prometheus` chart is a dependency under `condition: operators.prometheus.create,operators.create`, so every release with `operators.create: true` installs it: server only, no volume, Service `prometheus-server` in namespace `observability` on port 80. That is the address the module charts' KEDA ScaledObjects query by default (`autoscaling.prometheusAddress`). The chart renders the `observability` Namespace itself. Set `operators.prometheus.create: false` to keep your own Prometheus; then point the modules' `autoscaling.prometheusAddress` and `preflight.prometheus.address` at it. `preflight.probes.prometheus: true` adds a preflight check that the address answers `/-/ready`.

**CloudNativePG installs with the operators too (ADR-1638).** The upstream `cloudnative-pg` chart (0.29.2, operator 1.30.2) is a dependency under `condition: operators.cloudnativePg.create,operators.create`. It runs the PostgreSQL clusters that `memory-db` and `wiki-db` use. Its eleven CRDs come from the subchart itself, not from `templates/vendored-crds/`: upstream already marks them `helm.sh/resource-policy: keep`, so ADR-0792 permits no copy. Set `cloudnative-pg.crds.create: false` if you manage those CRDs some other way. This chart has no preflight probe for it yet, because no estate object uses a CloudNativePG kind yet.

The two probe Jobs are here too, on one toggle between them — the pre-install preflight and the post-install Envoy Gateway probe — and the sections on them below say what each does. The three MariaDB instances are the one part of the layer that is not here and will not be: each has exactly one consuming module, so each belongs to that module's own chart behind `database.create`.

## The broker is a dependency, not a copy

`chart/Chart.yaml` declares `nats` from `https://nats-io.github.io/k8s/helm/charts` at `2.14.6` — the version this organisation already runs — behind `condition: nats.create`. It is the estate's first non-yadgarhq chart dependency, and three things follow.

**Nothing is vendored into git** (ADR-0725). `chart/charts/` stays ignored and the release pipeline resolves the dependency before it packages or renders anything, because a STALE vendored subchart is silent on every tool this estate runs: `helm package`, `helm lint --strict` and `helm template` all exit 0 on a chart whose `Chart.yaml` pins one version while `charts/` holds another. **So run `helm dependency update chart` after cloning**, or every helm command here refuses with `found in Chart.yaml, but missing in charts/ directory: nats`.

**The condition is load-bearing.** A declared dependency renders unconditionally unless a `condition` names a values key that is false. Without it, the parent chart's default render would grow by the whole NATS release the day this chart is added, on every install, for every adopter.

**The published tarball carries the broker, and that is proved rather than assumed.** installing a chart does not resolve its dependencies — the install expects a self-contained package — so an adopter with no helm repositories configured gets a broker only if `helm package -u` vendored the HTTP-sourced chart into the artifact. `test_the_package_carries_every_declared_subchart` packages this chart and asserts `platform/charts/nats/Chart.yaml` is inside it, and that the number of vendored subcharts equals the number declared.

The broker's own values — the three accounts, their subject permissions and the `<< >>` escape that emits `$NATS_PASSWORD` unquoted — live under `nats:` in `chart/values.yaml`, moved from this organisation's Argo Application unchanged. The `nats-ingress` NetworkPolicy is NOT the upstream chart's: it is this estate's object and this chart renders it.

**The broker's TLS is a contract between two sets of keys; the cache's is this chart's own template.** `nats-tls` and `valkey-tls` are issued with the other leaves (ADR-0852). For NATS, `nats.tls.enabled` and `nats.tls.clientAuth` (`"off"` or `"required"`; NATS has no optional mode) are required with no default while `nats.create` is true (ADR-0845, ADR-0854). The upstream keys beside them do the work: `nats.config.nats.tls.{enabled, secretName: nats-tls}`, `nats.config.nats.tls.merge.{verify: true, ca_file: /etc/nats-certs/nats/ca.crt}` and, for the transport step only, `nats.config.merge.allow_non_tls`. With TLS on, the chart itself serves the NATS monitor over HTTPS on 8222 with the same leaf, and no plain-HTTP listener is left; `nats.config.monitor.tls.enabled` is not a switch and is refused if set. A render check refuses every disagreement between the two, and `nats.podTemplate.configChecksumAnnotation: true` rolls the broker on every config change, because `allow_non_tls` is not hot-reloadable. For valkey (B-V2), `valkey.tls.enabled`, `valkey.tls.clientAuth` (`"off"`, `"optional"` or `"required"`) and `valkey.tls.plaintext` are ALSO required with no default while `valkey.create` is true, the same way — there is no upstream chart to agree with, `templates/valkey.yaml` renders a `--tls-port` listener and a `VALKEY_TLS_AUTH_CLIENTS` env var (the break-glass for `--tls-auth-clients`) itself. A unix socket renders at every posture for the readiness and liveness probes; `plaintext: false` drops port 6379 from the Deployment, the Service and `valkey-ingress`. The liveness probe is credential-independent (`ping`, not an answer check) and, at every posture, re-checks a hash the startup script takes on boot of the mounted `valkey-password` file and, while TLS is on, of `tls.crt`, `tls.key` and `ca.crt` — valkey reads both its password and its TLS material once, at boot, so a rotation needs the restart that hash mismatch triggers (ledger 1437). The off posture (`enabled: false`, `clientAuth: "off"`, `plaintext: true`) renders the socket, the readiness/liveness move and nothing else. Always quote `"off"`: a bare off is YAML false.

## The bootstrap Jobs, and the Secrets nothing owns

Five credentials have **no source outside the installation**: `valkey-password`, `nats-auth`, `nats-auth-gateway`, `nats-auth-audit`, and the administrative bootstrap token that lets the first administrator exist before any administrator exists to create one. Their value is not a credential to some external system — it is created once, and everything derives from it. There is nobody to transcribe them from, so ADR-0750 rules that the chart mints them itself, with an **idempotent Job**, into a Secret that **neither Helm nor Argo tracks**.

Four properties make that safe rather than clever. `scripts/tests/test_bootstrap.py` asserts each of them, and each assertion has a constructed red case beside it.

1. **It never rewrites or rotates an existing Secret.** The script generates on _every_ run and POSTs — it does not read first, and it does not check whether the Secret is already there. The API server refuses the second POST and every one after it with `409 AlreadyExists`, the Job reads that answer as success, and the value it generated is discarded unused. There is no check-then-act window because there is no check, and the Role grants `create` alone, so the Job could not overwrite a live credential even if the script were wrong. **A restore is therefore ordinary:** create the Secret from your backup before you install, and the Job stands down.
2. **The chart never templates the Secret.** Because a Job POSTs it, the Secret is in neither Helm's release manifest nor Argo's tracked set. An uninstall does not delete it and a prune does not remove it, so the key outlives the release that created it.
3. **The value stays exportable.** The command is below, beside the install command rather than in a section somebody reaches later.
4. **The Role grants `create` and nothing else** — not `get`, not `list`, not `update`, not `patch`, not `delete`. That is ADR-0750's property 4 as ADR-0753 narrowed it. A compromised bootstrap pod learns nothing about the credentials it did not mint.

**`iam-keys` is a fifth, and you have to ask for it.** It is data-bearing: every stored name is AES-256-GCM ciphertext, and every username is found through an HMAC blind index. This chart used to refuse to mint it at all. That refusal was an ORDERING rather than a ban. ADR-0753 put its generation behind a key-identity marker in the `iam` binary that refuses a wrong key, and ordered that marker first, in a change of its own. `iam` v0.8.43 shipped the marker: the binary records which key set encrypted the rows and refuses to keep running under a different one. A regenerated key now fails loudly, where before it gave you an `iam` that **starts healthy and cannot decrypt the rows it already has**.

Set `bootstrap.iamKeys.create: true` and the Job mints `iam-keys` as a fourth `create`. It carries the two key files `iam` reads at boot — `encryption.key` and `blind-index.key`, 32 raw bytes each, the same pair `yadgarhq/argocd`'s `make secrets` loads from 1Password by hand. **The toggle defaults to false**, because an estate that already holds those keys must not be handed a second pair. Turn it on for an install against an empty database. Leave it off if you mint the keys yourself.

**One gap this chart does not close.** Nothing ties that toggle to an `iam` that carries the marker. Turn the toggle on while pinning `iam` backwards to a release older than v0.8.43 and you get a Job-minted key beside a binary that cannot refuse it — the exact failure the marker exists to prevent. The parent chart pins every module together, so you reach this only by deliberately overriding one module's tag backwards.

**Rotation is not provided.** Deleting a Secret and re-running the Job mints a _different_ value, which is destructive for anything already encrypted under the old one.

**If you rotate `nats-auth`, `nats-auth-gateway` or `nats-auth-audit`, the broker restarts itself (ADR-0924, ledger 1440).** `iam`, `gateway` and `audit` pick up a new password on their own: each watches its mounted `NATS_PASSWORD_FILE` and exits when it changes (ADR-0523), so Kubernetes restarts it onto the new value. The broker reads all three Secrets as mounted directories, never from its environment. A wrapper in the `nats` container hashes all three files before it reads them, and the liveness probe re-checks that hash beside `/healthz`. Once kubelet refreshes the volume on the node, the probe fails, and three failed checks (up to 90 seconds at the upstream 30 s x 3) restart the container in place onto the new value. The pod, its UID and the StatefulSet spec do not change, so Argo sees nothing. The TLS leaf and CA are not in the hash; the reloader still reloads them without a restart.

Expect a short full broker outage per rotation, for every account. The broker runs one replica, a temporary D55 deviation until clustering ships (ledger 1519). The bound is kubelet's Secret-volume refresh, plus up to 90 seconds of liveness checks, plus the lame-duck drain inside the 60-second termination grace, plus up to 60 seconds of client redial: a client that restarted onto the new password before the broker did is refused, and redials every 60 seconds (ADR-0893). The clients add a term of their own. Each client pod polls its password file every `tlsRotation.pollSeconds` (60 s) and then waits a per-pod splay of up to `tlsRotation.splayMaxSeconds` (300 s by default) before it exits (ADR-0523). The broker usually restarts first, so a client that still holds the old password is refused until it has restarted. That adds up to 60 + 300 = 360 seconds, plus the pod restart, after kubelet refreshes the client's volume. The broker terms and the client terms run in parallel, so the worst case per client is kubelet's refresh plus the larger of the two paths. With the defaults the client path is larger: about 6 minutes plus the pod restart. A higher `splayMaxSeconds` raises the bound by the same amount. This bound is derived from Kubernetes' and NATS' documented behaviour, not measured on this chart. The broker image must carry a shell, so the chart refuses a non-alpine broker image at render time.

**Upgrading to the release that adds `nats-auth-audit` (audit AU3, ADR-1697) rolls the broker once.** The `nats-config` ConfigMap gains the `audit` account and iam's new grants, and `nats.podTemplate.configChecksumAnnotation` is `true`, so the one broker replica restarts on the sync: a short full broker outage (ADR-0924). With `bootstrap.create` true, the `pre-upgrade` Job (Argo's `PreSync`) mints `nats-auth-audit` before the StatefulSet changes, and leaves the existing Secrets untouched. It mints it only while `nats.create` is on. **With `bootstrap.create` false, create `nats-auth-audit` (key `password`) yourself BEFORE you upgrade.** The broker mounts it as a required volume, so without it the pod never starts, and `iam` and `gateway` lose the broker with it. `MIGRATION_NOTES.md` has the command.

**The fallback.** If `nats-0` has not restarted a few minutes after the new Secret exists (`kubectl -n yadgar get pod nats-0` shows no new restart), restart it yourself:

```sh
kubectl -n yadgar delete pod nats-0
```

**Use `delete pod`, not `kubectl rollout restart statefulset/nats`.** This organisation's Argo Application sets `syncPolicy.automated.selfHeal: true` (`yadgarhq/argocd`'s `applications/yadgar.yaml`), and `rollout restart` writes a `restartedAt` annotation the committed pod template does not carry — Argo reads that as drift and reverts it, which restarts the broker a second time, unplanned. Deleting the Pod directly leaves the StatefulSet's own spec untouched, so Argo sees nothing to revert. `iam` and `gateway` need no restart of their own: the first 60-second redial after the broker is back succeeds.

**If you rotate `valkey-password`, the cache restarts itself (ledger 1437).** `gateway` watches its mounted copy and exits when it changes (ADR-0523). The cache reads the same Secret as a mounted file, never from its environment; its startup script hashes that file and the liveness probe re-checks the hash, so once kubelet refreshes the volume on the node, three failed checks (about 30 seconds at the probe defaults) restart valkey onto the new value. Expect two kinds of window, bounded by the two kubelet refreshes plus that 30 seconds. While `gateway` and valkey hold different passwords, `gateway` answers rate-limited requests with 503 — deliberately, because a rejected credential never takes the local floor. While valkey is NotReady or restarting, the cache is unreachable, and `gateway` serves rate-limited requests on its local floor instead. This bound is Kubernetes' documented behaviour, not a measurement on this chart. Each restart empties the cache, token buckets and epoch counters included, as any restart does. If valkey has not restarted after a few minutes (`kubectl -n yadgar get pod -l app.kubernetes.io/name=valkey` shows no new restart), restart it yourself, with `delete pod` for the same Argo reason as above:

```sh
kubectl -n yadgar delete pod -l app.kubernetes.io/name=valkey
```

## The ladder, which is the reason these objects live together

`chart/values.yaml` carries the forty-three internal leaves as a **map keyed by name**, each entry with its own `renewBefore` (two of them, `rank-client-tls` and `embed-client-tls`, render only under `valkey.callers.<name>.create`). Those values are **one invariant, not forty-three settings**: they are distinct and six hours apart, so at most one service restarts per renewal instant. The edge leaf's 720h belongs to the same ladder and is held out of the map, because a different toggle renders it.

Every leaf has exactly one consuming module, so ADR-0752's rule that a single-consumer object stays with its module would put each of them in a different repository. ADR-0754 is the amendment that does not: **an object whose correctness depends on an invariant spanning its siblings belongs with the invariant, not with its consumer.** An invariant is checkable only where every one of its terms is visible at once. In one values file the ladder is a map with one gate over it; spread over seven repositories it is seven numbers nobody compares.

`scripts/tests/test_ladder.py` is that gate. It asserts the number of Certificate objects it examined and the set of ladder values it found, **per render**, and it fails with both numbers in the message. The count is asserted rather than printed, because a gate that renders a set, finds no violation among zero members and reports a pass has proved nothing.

## The render check, and the trap in testing it

`chart/templates/render-checks.yaml` refuses at render time when the target does not have the API a toggle asked for, naming the operator that provides it and the toggle that asked. Without it a toggle set true on a cluster with no cert-manager renders cleanly and fails at apply with `no matches for kind Certificate` — half-way through an install, naming a kind rather than a prerequisite.

**Two checks, one per operator rather than one per kind.** Everything the certificate half renders comes from `cert-manager.io/v1`, so those share a check. `gatewayListener.create` renders three kinds from TWO groups and also carries ONE check — and **which group it names is the whole decision**. The Gateway API's own `gateway.networking.k8s.io/v1` is a SPECIFICATION that Istio and every other implementation registers, so a check on it is green on a cluster with the Gateway API CRDs and no Envoy Gateway anywhere: it names a specification and can never be the refusal that names Envoy Gateway. The same cluster serves `gateway.networking.x-k8s.io/v1alpha1` too. Three plausible strings, one correct — the check targets `gateway.envoyproxy.io/v1alpha1`, the EnvoyProxy's own group, which no other implementation registers. The string is recorded in `chart/values.yaml` beside the toggle, read off Envoy Gateway at the version this estate pins, and a gate asserts the recorded string and the check's own literal agree.

**`helm template` does not populate `.Capabilities.APIVersions` with CRD-backed groups from anywhere but a live cluster.** So a bare render is refused whatever the target holds, and a red case built that way cannot tell "the check works" apart from "the renderer always answers false". `scripts/tests/test_render_checks.py` therefore constructs **both** halves of every pair with `--api-versions`: the red case names a group no check asks for, the green case names the group the check wants. It asserts how many pairs it exercised against the number of checks the chart declares, so a check deleted from the chart reddens the suite on the count.

**With more than one check the construction is not "name the group under test".** `fail` aborts the whole render at the FIRST failing check and the refusal names only that one, so a red case that leaves a second check unsatisfied refuses for THAT check's reason. The green case therefore names EVERY group the render's checks ask for, and the red case for a check names every one of those groups EXCEPT its own, plus a filler group no check asks for. Both halves of that are what make the refusal attributable to the check under test, and both are asserted rather than described.

## Layout

```
chart/Chart.yaml                           the chart
chart/values.yaml                          every toggle, every leaf and the ladder, with the reasoning beside each
chart/templates/_require_api.tpl           the render check's definition — a partial, which helm never renders
chart/templates/render-checks.yaml         where it is CALLED, which is what makes the refusal happen
chart/templates/internal-ca.yaml           the self-signed Issuer, the CA Certificate and the CA Issuer
chart/templates/certificates.yaml          the forty-three internal leaves, from the map in values.yaml
chart/templates/edge-certificate.yaml      the edge leaf; issuerRef falls back to the internal CA if left empty, else required
chart/templates/bootstrap-rbac.yaml        the one identity both Jobs run as — `create` on secrets, nothing else
chart/templates/bootstrap-secrets.yaml     the machine-only credentials, minted by a pre-install hook
chart/templates/admin-bootstrap-token.yaml the one credential an operator reads out, in its own file
chart/templates/gateway-listener.yaml       the GatewayClass, the Gateway, the EnvoyProxy that places its data plane, the BackendTrafficPolicy that sets Envoy's upstream idle timeout, and the ClientTrafficPolicy that bounds the edge's request-headers wait and its client idle time
chart/templates/valkey.yaml                 the one shared cache — a Deployment and a Service, no persistence
chart/templates/ingress-policies.yaml       who may dial the cache and who may dial the broker
chart/templates/_preflight.tpl              the probe/toggle tie, and the refusal when the two disagree
chart/templates/preflight.yaml              the pre-install Job that proves a controller is running
chart/templates/preflight-rbac.yaml         the preflight's own identity, separate from the bootstrap's
chart/templates/envoy-gateway-probe.yaml    the post-install Job that proves Envoy Gateway programs a Gateway
chart/templates/envoy-gateway-probe-rbac.yaml  that Job's own identity — `create` on Gateways and EnvoyProxies, `get`/`delete` on its own by name
example/values.yaml                        what an adopter commits in their own repository
MIGRATION_NOTES.md                         the steps an operator runs by hand for a release that needs them
scripts/tests/                             the ladder gate, the render-check harness, the bootstrap, preflight and shared-infrastructure gates
```

## Adopting this in your own installation

You clone nothing and you fork nothing. Copy `example/values.yaml` into your own GitOps repository, set `edgeTLS.issuerRef.name` and `edgeTLS.issuerRef.kind` to your own certificate authority, and point your Application at the published chart.

```sh
helm install platform yadgar/platform --namespace yadgar --create-namespace --timeout 25m -f values.yaml
```

**`--timeout 25m` is required rather than decorative, and the number comes from the probe's own bound.** Helm's `--timeout` defaults to `5m0s` and is documented as the time to wait for any individual Kubernetes operation, hook Jobs included. The post-install Envoy Gateway probe bounds itself at `preflight.envoyGateway.timeoutSeconds`, 300 seconds — and it composes three bounded loops, because it deletes any EnvoyProxy and any Gateway of its fixed name and waits for each to be gone before it creates its own, and then waits for the Gateway to be programmed. So its worst case is 900 seconds against a default budget of 300, and helm's clock starts when the hook Job is CREATED, so pod scheduling and image pull come out of that budget too. Left at the default, helm aborts first every time and reports `timed out waiting for the condition` in place of the probe's own diagnostic, which names Envoy Gateway. The pre-install preflight sets the larger number: with every probe on it runs eight bounded loops of `preflight.timeoutSeconds` (120 seconds), so its worst case is 960 seconds, and 25 minutes covers that with a 300-second margin. That margin is a stated ceiling for scheduling and image pull, not a measurement of them. Each probe script also keeps its own wall-clock budget of exactly its composed loops (ledger 1235): every loop reads the clock, so a poll's own request counts against its bound, and on a slow API server the script names the slow operator before any deadline fires.

**Every hook Job also ends on its own clock** (ledger 1224). Each carries an `activeDeadlineSeconds` computed from its composed loops plus a margin — a backstop behind the probe scripts' own wall-clock budget, for a pod that never schedules or an image that never pulls — and every `curl` in its script carries `--max-time` and `--connect-timeout`, so a pod that never pulls its image or an API server that never answers fails the install instead of holding it open. The preflight's deadline is its loops × `preflight.timeoutSeconds` + 300 (1260 seconds with every probe on), the Envoy Gateway probe's is 3 × 300 + 300 = 1200, and each bootstrap Job's covers its pod backoff and five attempts (500 seconds at most). The probes' pods get a termination grace period long enough for the trap to finish the request in flight and delete what the probe made. Each deadline plus that grace ends inside the 25 minutes, so helm reports the Job's own failure rather than `timed out waiting for the condition`, and `test_hook_deadlines.py` keeps it that way. Three upstream hook Jobs carry no deadline, because their charts expose no key for one: cert-manager's `startupapicheck`, Envoy Gateway's `certgen` and Argo CD's `redis-secret-init`, all in the operators release.

**Then export what the bootstrap Jobs minted.** The Jobs mint five Secrets at the default and six with `bootstrap.iamKeys.create` on. Nothing tracks any of them, which is what keeps an uninstall or a prune from deleting them — and it is also what leaves nothing backing them up. A cluster deleted without an export loses the values for good. Run these six commands after the first install, and store the output where you store your other backups. The last of them only returns something when `iam-keys` exists on the cluster.

```sh
kubectl -n yadgar get secret valkey-password -o yaml
kubectl -n yadgar get secret nats-auth -o yaml
kubectl -n yadgar get secret nats-auth-gateway -o yaml
kubectl -n yadgar get secret nats-auth-audit -o yaml
kubectl -n yadgar get secret admin-bootstrap-token -o yaml
kubectl -n yadgar get secret yadgar-internal-ca -o yaml
kubectl -n yadgar get secret iam-keys -o yaml
```

**The sixth is a different kind of Secret, and the difference is worth stating rather than blurring.** `yadgar-internal-ca` holds the internal authority's private key, and losing that material invalidates every certificate issued under it. It is written by cert-manager from the `isCA` Certificate in `chart/templates/internal-ca.yaml` — neither Job mints it — so ADR-0750's property 3 does not strictly bind it. It is listed here because the hazard is the same one, and naming a hazard while withholding its remedy helps nobody.

**The seventh is the one whose loss destroys data, and it is exported only if you asked for it.** `iam-keys` exists on this cluster only when `bootstrap.iamKeys.create` is true, or when you minted it yourself. Losing it does not cost a rotation: every stored name is encrypted under `encryption.key` and every username is found through `blind-index.key`, so a database that outlives the Secret holds rows nothing can read. Export it first, and store it where you store the rest.

**What `helm uninstall` leaves behind, deliberately.** The ServiceAccount, the Role, the RoleBinding and the two completed Jobs carry `hook-delete-policy: before-hook-creation` and nothing else, so all five remain after the release is gone. The design asks for exactly that, and `hook-succeeded` is not set. It would not delete the ServiceAccount before the Jobs finish, because Helm deletes `hook-succeeded` objects only after every hook of the event has run, and no cluster run has measured it here. The residual grant is real and it is bounded. Anyone who can create a pod in that namespace can mount that ServiceAccount and `create` Secrets there — and nothing else, because the Role holds no `get`, no `list`, no `update` and no `delete`, and it is namespaced. Delete the triple by hand if the namespace outlives the release.

**And the two probe Jobs leave a triple each, with grants of their own.** The preflight Job runs as its own ServiceAccount under its own Role, and the post-install Envoy Gateway probe runs as a third — both residual for the same reason and by the same mechanism. The preflight's grant is `create`, `get` and `delete` — never `list` — on the kinds the probes create, and `create` alone on the two kinds they only dry-run (MariaDB and the CloudNativePG Cluster), and only on the kinds the probes this install enables actually touch, plus `get` and `delete` on the one Secret cert-manager writes for the probe Certificate, by name; the probe's is `create` on Gateways and EnvoyProxies, and `get` and `delete` only on its own two objects by name, so it cannot touch the edge's Gateway or EnvoyProxy. Both are namespaced like the bootstrap's. Delete them by hand alongside it.

**The preflight refuses the install rather than decorating it.** It runs before every other hook, creates one object per enabled operator, waits for that operator's controller to act on it, deletes it and reports how many operators it probed — asserting that number against how many its values enabled. A cluster whose CRDs are registered but whose controller is absent is the case it exists to name, and the install stops there instead of hanging later on objects that never go Ready. It probes only what the install actually renders: every probe's default follows the toggle that renders what it probes, so a bare `helm install` of this chart with no values runs no probe and renders no Job at all. Set `preflight.enabled: false` to drop it.

**Envoy Gateway is probed AFTER the install, in a Job of its own, and the phase is the whole reason.** A pre-install probe of it could not go red. `Accepted=True` on a GatewayClass is a condition already persisted in etcd, so it stays there with the controller at zero replicas; and `gatewayListener.create` renders the GatewayClass itself, so on a fresh install there is nothing to bind to yet. The post-install Job runs once the release's objects exist: it creates a Gateway the controller has never seen, on the class this chart rendered and on an EnvoyProxy of its own that copies the listener's replicas, scheduling and Service type but never its pinned nodePort (the edge Service already holds that port), waits for Envoy Gateway to mark it `Programmed=True` **with the message that operator writes when an address has been assigned**, and deletes the Gateway and then its EnvoyProxy on every exit path. A fresh object has no status, so only a running controller can give it one. The message is required alongside the condition because a Gateway carries two conditions named `Programmed` — the object's and each listener's — and only the object's means the data plane is reachable; `preflight.envoyGateway.programmedMessage` records the wording, so an Envoy Gateway upgrade that rewords it turns the probe red rather than quietly weakening it. Its default follows `gatewayListener.create` exactly as the other probes follow theirs, and `preflight.enabled: false` drops it too.

The administrative bootstrap token is the one of the five a person actually reads. Hand it to the first administrator with:

```sh
kubectl -n yadgar get secret admin-bootstrap-token -o jsonpath='{.data.token}' | base64 -d; echo
```

**Read it again after every cluster rebuild.** The Job mints a new token when the Secret is gone, so a value copied from before the rebuild agrees with nothing. The Secret is never _absent_ — it is present, ready, and wrong — and no existence check can tell the two apart.

**Envoy Gateway is your prerequisite too, if you turn the listener on.** `gatewayListener.envoyProxy.serviceType` defaults to `LoadBalancer`, which is the right answer on a cluster with a load-balancer controller. A cluster without one — kind, bare metal — never gets an address assigned, and the edge Gateway never reaches `Programmed`.

**On kind or bare metal, expose the edge as a pinned NodePort.** Set the Service type to `NodePort` and pin the HTTPS listener's nodePort, so a host port mapped to it keeps pointing at it. On kind, also place the Envoy pods on the control-plane node, which is the node `extraPortMappings` forwards to. kind taints that node, so the toleration is required beside the selector. This organisation's kind cluster runs exactly these values (ADR-0809):

```yaml
gatewayListener:
  create: true
  envoyProxy:
    serviceType: NodePort
    httpsNodePort: 30443 # kind's extraPortMappings maps a host port to this
    pod:
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
```

`pod.nodeSelector` and `pod.tolerations` render verbatim into Envoy Gateway's `envoyDeployment.pod`. `httpsNodePort` renders as a StrategicMerge `envoyService.patch` on the Service port `443`, because the EnvoyProxy API has no nodePort field. Left unset, none of the three renders, and the EnvoyProxy is the one this chart rendered before these keys existed. Envoy Gateway defaults the Service's `externalTrafficPolicy` to `Local`, so the client source address survives and no key is needed for it.

**cert-manager is your prerequisite and this chart never installs it.** That is the estate's standing rule for every operator — cert-manager, mariadb-operator, KEDA, Envoy Gateway and Argo CD are the adopter's to install, and a chart that needs one checks the API and refuses at render when it is absent.

## What this is NOT

**It is not a reference deployment.** `yadgarhq/argocd`'s `applications/yadgar.yaml` is, and it stays opinionated on purpose. This chart is what an adopter with their own cluster renders; that Application is what this organisation runs.

**It does not install an operator, and it never will.** See above.

**It holds no secret.** This repository is public. The data-bearing secrets of the platform layer — the internal CA's private key among them — are cert-manager's or are minted inside the installation by a Job the chart renders (ADR-0750), and neither reaches a file here.
