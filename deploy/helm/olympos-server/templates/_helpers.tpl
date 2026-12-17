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
GOMEMLIMIT for the server: goMemLimit when set, else goMemLimitPercent of
resources.limits.memory in MiB, else nothing (no memory limit, or one this
template cannot read). Kubernetes quantities: an integer or decimal number of
bytes with one of the suffixes k, M, G, T, Ki, Mi, Gi, Ti, or none.
*/ -}}
{{- define "olympos-server.goMemLimit" -}}
{{- if .Values.goMemLimit -}}
{{ .Values.goMemLimit }}
{{- else if and .Values.goMemLimitPercent .Values.resources .Values.resources.limits .Values.resources.limits.memory -}}
{{- $mem := toString .Values.resources.limits.memory -}}
{{- $units := dict "" 1 "k" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $num := regexFind "^[0-9]+(\\.[0-9]+)?" $mem -}}
{{- $unit := trimPrefix $num $mem -}}
{{- if and $num (hasKey $units $unit) -}}
{{- $mib := divf (mulf (float64 $num) (get $units $unit) (float64 .Values.goMemLimitPercent)) 104857600 -}}
{{- if ge (int64 $mib) 1 -}}
{{ int64 $mib }}MiB
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
