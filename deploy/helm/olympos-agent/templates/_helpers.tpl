{{- define "olympos-agent.labels" -}}
app.kubernetes.io/name: olympos-agent
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "olympos-agent.selector" -}}
app.kubernetes.io/name: olympos-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "olympos-agent.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}

{{/*
olympos-probe. Its objects have their own name label, so the agent's
selector never matches probe pods. Every probe value read here has a
fallback equal to its default in values.yaml: an upgrade with
--reuse-values from a release older than the probe keeps that release's
values, which have no probe section (chart_test.go checks the fallbacks).
*/}}
{{- define "olympos-probe.labels" -}}
app.kubernetes.io/name: olympos-probe
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "olympos-probe.selector" -}}
app.kubernetes.io/name: olympos-probe
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{/* "true" unless probe.enabled is false: on by default, also for old values. */}}
{{- define "olympos-probe.enabled" -}}
{{- $p := .Values.probe | default dict -}}
{{- ne (toString (index $p "enabled")) "false" -}}
{{- end -}}
{{- /* "true" unless identity.manageSecrets is false (#59); a release older
than the value has no identity section and keeps managing them. */}}
{{- define "olympos-agent.manageSecrets" -}}
{{- $i := .Values.identity | default dict -}}
{{- ne (toString (index $i "manageSecrets")) "false" -}}
{{- end -}}
{{- /* The Falco image (runtime detection). scripts/falco-pin.sh reads these
three lines: keep each value on its own line. */}}
{{- define "olympos-runtime.falcoRepository" -}}docker.io/falcosecurity/falco{{- end -}}
{{- define "olympos-runtime.falcoTag" -}}0.45.2{{- end -}}
{{- define "olympos-runtime.falcoDigest" -}}sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e{{- end -}}
{{- define "olympos-runtime.falcoImage" -}}
{{- (.Values.runtime | default dict).imageRepository | default (include "olympos-runtime.falcoRepository" .) -}}
:{{ include "olympos-runtime.falcoTag" . }}@{{ include "olympos-runtime.falcoDigest" . }}
{{- end -}}
{{- define "olympos-runtime.labels" -}}
app.kubernetes.io/name: olympos-falco
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ include "olympos-runtime.falcoTag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "olympos-runtime.selector" -}}
app.kubernetes.io/name: olympos-falco
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "olympos-probe.image" -}}
{{- $img := (.Values.probe | default dict).image | default dict -}}
{{- $repo := $img.repository | default "ghcr.io/warewave-technology/olympos-probe" -}}
{{- if $img.digest -}}
{{ $repo }}@{{ $img.digest }}
{{- else -}}
{{ $repo }}:{{ default .Chart.AppVersion $img.tag }}
{{- end -}}
{{- end -}}
