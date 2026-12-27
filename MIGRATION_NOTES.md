# Migration notes

Steps an operator runs by hand when a release of this chart needs them. The newest entry is first.

## audit AU3: the broker account for `audit` (yaadgaar #844)

**The broker rolls once on sync.** The `nats-config` ConfigMap gains the `audit` account and iam's new grants. `nats.podTemplate.configChecksumAnnotation` is `true`, so the one broker replica restarts: a short full broker outage (ADR-0924). P7 (yaadgaar #840) schedules this sync.

**With `bootstrap.create: true`** (this organisation's estate), do nothing. The `pre-upgrade` Job (Argo's `PreSync`) mints `nats-auth-audit` before the StatefulSet changes. It leaves `nats-auth` and `nats-auth-gateway` untouched.

**With `bootstrap.create: false`**, create the Secret BEFORE the upgrade. The broker mounts it as a required volume, so without it the pod never starts, and `iam` and `gateway` lose the broker with it:

```sh
kubectl -n yadgar create secret generic nats-auth-audit \
  --from-literal=password="$(head -c 33 /dev/urandom | base64 | tr -d '\n')"
```

With `nats.create: false` this chart mints no `nats-auth-audit`. An adopter who runs their own broker creates the Secret for the `audit` pod themselves.

**Other repositories, before the pin moves to this release:**

1. yadgarhq/argocd `scripts/gates/test_no_two_owners.py`: add `"nats-auth-audit"` to `EXPECTED_MINTED["bootstrap-secrets"]`.
2. yadgarhq/chart `scripts/tests/test_argocd_values.py`: `BOOTSTRAP_JOB_SECONDS = 500 + 30` becomes `550 + 30`. With `iamKeys.create: true` the `bootstrap-secrets` Job makes 5 requests, so its `activeDeadlineSeconds` is 550. The allowance per attempt becomes 3415 s. Seven attempts plus 1200 s of backoff is 25105 s, under `controller.sync.timeout.seconds: "25200"`.
3. This release issues no `audit-caller` client leaf. `audit` presents that leaf to `audit-db` and to the broker, so `audit` reaches neither until the leaf exists. The plan gives the leaf to no stage; the #844 note hands it to P7 (#840).
