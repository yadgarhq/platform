{{/*
THE OPT-IN CALLERS OF THE CACHE (cache CP3, yaadgaar 1433). `rank` and `embed` each
dial the estate Valkey with their own client leaf (`rank-client-tls`,
`embed-client-tls`) and are admitted by a `valkey-ingress` peer. Neither workload
renders in every parent chart version, and a client leaf that no caller mounts
fails the parent's `test_every_issued_client_leaf_is_mounted_by_its_caller` gate in
yadgarhq/argocd. So the leaf and the peer are issued ONLY WHEN THE PARENT SAYS THE
CALLER EXISTS, through `valkey.callers.<name>.create`, false by default.

ON ONLY FOR THE BOOL `true`. Any other value is off here, and `render-checks.yaml`
refuses a non-bool outright, so a quoted `"false"` can never switch the leaf and
the network opening on by accident of its type.

THE LEAF NAME TO CALLER MAP IS A LITERAL, and that is the design: the leaf keys
stay in `certificates.leaves` (the ladder still sees every rung), and this map is
the one place that says which leaf is gated by which caller.
*/}}
{{- define "platform.callers.leaves" -}}
{{- dict "rank-client-tls" "rank" "embed-client-tls" "embed" | toJson -}}
{{- end -}}

{{/* "true" when `valkey.callers.<name>.create` is the bool true, "" otherwise.
Call: include "platform.callers.on" (list $ "rank") */}}
{{- define "platform.callers.on" -}}
{{- $root := index . 0 -}}
{{- $name := index . 1 -}}
{{- $on := false -}}
{{- with $root.Values.valkey -}}
{{- if kindIs "map" . -}}
{{- with index . "callers" -}}
{{- if kindIs "map" . -}}
{{- with index . $name -}}
{{- if kindIs "map" . -}}
{{- $on = eq (index . "create" | toString) "true" -}}
{{- if not (kindIs "bool" (index . "create")) -}}{{- $on = false -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $on -}}true{{- end -}}
{{- end -}}
