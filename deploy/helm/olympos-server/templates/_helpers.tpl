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
to 100) of resources.limits.memory in MiB, else nothing (no memory limit,
one this template cannot read, or a percentage of 0 or less). Kubernetes
quantities: an integer or decimal number of bytes with one of the suffixes
k, M, G, T, Ki, Mi, Gi, Ti, or none. goMemLimit is in Go's units, which the
Go runtime reads at start and refuses otherwise (a server that crash-loops
on "malformed GOMEMLIMIT"): a whole number with B, KiB, MiB, GiB or TiB, or
off. A bare number would be bytes, so it needs its unit here. Under 64MiB
the garbage collector would run almost all the time, and past 1024TiB the
runtime cannot read it, so either fails the install; so does a
goMemLimitPercent that is not a number, or that gives less than 64MiB
(docs/security-review-v0.9.md findings 21 and 28).
*/ -}}
{{- define "olympos-server.goMemLimit" -}}
{{- if .Values.goMemLimit -}}
{{- $limit := toString .Values.goMemLimit -}}
{{- if ne $limit "off" -}}
{{- if not (regexMatch "^[0-9]{1,16}(B|KiB|MiB|GiB|TiB)$" $limit) -}}
{{- fail (printf "goMemLimit %q is not a Go memory limit: write a whole number with B, KiB, MiB, GiB or TiB (800MiB, not the Kubernetes 800Mi), or off" $limit) -}}
{{- end -}}
{{- $units := dict "B" 1 "KiB" 1024 "MiB" 1048576 "GiB" 1073741824 "TiB" 1099511627776 -}}
{{- $digits := regexFind "^[0-9]+" $limit -}}
{{- $bytes := mulf (float64 $digits) (get $units (trimPrefix $digits $limit)) -}}
{{- if lt $bytes 67108864.0 -}}
{{- fail (printf "goMemLimit %q is under 64MiB: the garbage collector would run almost all the time" $limit) -}}
{{- end -}}
{{- if gt $bytes 1125899906842624.0 -}}
{{- fail (printf "goMemLimit %q is over 1024TiB: the Go runtime cannot read it" $limit) -}}
{{- end -}}
{{- end -}}
{{ $limit }}
{{- else if not (or (kindIs "invalid" .Values.goMemLimitPercent) (eq (toString .Values.goMemLimitPercent) "")) -}}
{{- $p := toString .Values.goMemLimitPercent -}}
{{- if or (kindIs "bool" .Values.goMemLimitPercent) (not (regexMatch "^-?[0-9]+(\\.[0-9]+)?([eE][+-]?[0-9]+)?$" $p)) -}}
{{- fail (printf "goMemLimitPercent %q is not a number: write a percentage of resources.limits.memory, 1 to 100, or 0 for none" $p) -}}
{{- end -}}
{{- $pct := float64 $p -}}
{{- if gt $pct 100.0 -}}
{{- $pct = 100.0 -}}
{{- end -}}
{{- if and (gt $pct 0.0) .Values.resources .Values.resources.limits .Values.resources.limits.memory -}}
{{- $mem := toString .Values.resources.limits.memory -}}
{{- $units := dict "" 1 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $num := regexFind "^[0-9]+(\\.[0-9]+)?" $mem -}}
{{- $unit := trimPrefix $num $mem -}}
{{- if and $num (hasKey $units $unit) -}}
{{- $mib := int64 (floor (divf (mulf (float64 $num) (get $units $unit) $pct) 104857600)) -}}
{{- if lt $mib 64 -}}
{{- fail (printf "goMemLimitPercent %s of the memory limit %s is %dMiB, under 64MiB: the garbage collector would run almost all the time; raise the limit or set goMemLimitPercent to 0" $p $mem $mib) -}}
{{- end -}}
{{ $mib }}MiB
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
