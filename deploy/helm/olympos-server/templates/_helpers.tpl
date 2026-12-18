{{- define "olympos-server.labels" -}}
app.kubernetes.io/name: olympos-server
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "olympos-server.selector" -}}
app.kubernetes.io/name: olympos-server
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "olympos-server.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}
{{- define "olympos-server.postgresqlSelector" -}}
app.kubernetes.io/name: olympos-postgresql
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- /*
GOMEMLIMIT for the server: goMemLimit when set, else goMemLimitPercent (held
to 1–100) of resources.limits.memory in MiB, else nothing (no memory limit,
one this template cannot read, or a percentage of 0). Kubernetes quantities:
an integer or decimal number of bytes with one of the suffixes k, M, G, T,
Ki, Mi, Gi, Ti, or none. goMemLimit is in Go's units, which the Go runtime
reads at start and refuses otherwise (a server that crash-loops on
"malformed GOMEMLIMIT"): a whole number with B, KiB, MiB, GiB or TiB, or
off. A bare number would be bytes, so it needs its unit here.
*/ -}}
{{- define "olympos-server.goMemLimit" -}}
{{- if .Values.goMemLimit -}}
{{- $limit := toString .Values.goMemLimit -}}
{{- if not (regexMatch "^([0-9]+(B|KiB|MiB|GiB|TiB)|off)$" $limit) -}}
{{- fail (printf "goMemLimit %q is not a Go memory limit: write a whole number with B, KiB, MiB, GiB or TiB (800MiB, not the Kubernetes 800Mi), or off" $limit) -}}
{{- end -}}
{{ $limit }}
{{- else if and .Values.goMemLimitPercent (gt (int64 .Values.goMemLimitPercent) 0) .Values.resources .Values.resources.limits .Values.resources.limits.memory -}}
{{- $pct := min (int64 .Values.goMemLimitPercent) 100 -}}
{{- $mem := toString .Values.resources.limits.memory -}}
{{- $units := dict "" 1 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $num := regexFind "^[0-9]+(\\.[0-9]+)?" $mem -}}
{{- $unit := trimPrefix $num $mem -}}
{{- if and $num (hasKey $units $unit) -}}
{{- $mib := divf (mulf (float64 $num) (get $units $unit) (float64 $pct)) 104857600 -}}
{{- if ge (int64 $mib) 1 -}}
{{ int64 $mib }}MiB
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
