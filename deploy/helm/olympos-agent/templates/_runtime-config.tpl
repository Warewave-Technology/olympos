{{- /* Falco's configuration, for the olympos-falco-config ConfigMap and its
checksum on the DaemonSet (runtime.yaml). */}}
{{- define "olympos-runtime.falcoConfig" -}}
{{- $r := .Values.runtime | default dict -}}
# Rendered by the Olympos agent chart. Falco reads only this file (-c):
# the image's /etc/falco/falco.yaml and config.d are not loaded.
rules_files:
  - /etc/falco/falco_rules.yaml
  - /etc/olympos/falco/rules/olympos_rules.yaml
{{- if (dig "baseline" "enabled" false $r) }}
  - /etc/olympos/falco/rules/olympos_baseline.yaml
{{- end }}
{{- if ($r.customRulesConfigMap) }}
  - /etc/olympos/falco/custom
{{- end }}
engine:
  kind: modern_ebpf
  modern_ebpf:
    cpus_for_each_buffer: 2
    buf_size_preset: 4
    drop_failed_exit: false
# The container plugin gives the container.* fields. Its engines read
# metadata from the container runtime sockets, which are full control of
# every container on the node. No socket is mounted. containerd and cri stay
# enabled because an engine also recognizes its containers' cgroups: without
# it every process is container.id=host. Their socket is a path under
# HOST_ROOT that does not exist (only /host/proc and three files of /host/etc
# are mounted), so container.id comes from the cgroup and the agent maps it
# to the pod.
load_plugins: [container]
plugins:
  - name: container
    library_path: libcontainer.so
    init_config:
      label_max_len: 100
      with_size: false
      engines:
        docker: {enabled: false}
        podman: {enabled: false}
        containerd: {enabled: true, sockets: [/run/olympos/no-runtime-socket]}
        cri: {enabled: true, sockets: [/run/olympos/no-runtime-socket]}
        lxc: {enabled: false}
        libvirt_lxc: {enabled: false}
        bpm: {enabled: false}
plugins_hostinfo: true
time_format_iso_8601: true
priority: debug
rule_matching: first
# The rendered message holds the full command line: never emitted. The
# agent reads output_fields and redacts them before they leave the cluster.
json_output: true
json_include_output_property: false
json_include_message_property: false
json_include_output_fields_property: true
json_include_tags_property: true
buffered_outputs: false
append_output:
  - extra_fields:
      - proc.exepath
      - proc.name
      - proc.cmdline
      - proc.pid
      - proc.ppid
      - proc.aname[2]
      - proc.aname[3]
      - proc.aname[4]
      - proc.pname
      - proc.pcmdline
      - user.name
      - user.uid
      - container.id
      - fd.name
      - fd.sip
      - fd.sport
      - evt.type
stdout_output: {enabled: true}
syslog_output: {enabled: false}
# No listening port: readiness is the probe line in the log (sensor states).
webserver: {enabled: false}
log_stderr: true
log_syslog: false
log_level: info
libs_logger: {enabled: true, severity: info}
syscall_event_drops:
  threshold: .1
  actions: [log, alert]
  rate: .03333
  max_burst: 1
# A snapshot every 5 min, for the kernel drop counters.
metrics:
  enabled: true
  interval: 5m
  output_rule: true
  rules_counters_enabled: false
  resource_utilization_enabled: true
  state_counters_enabled: true
  kernel_event_counters_enabled: true
  kernel_event_counters_per_cpu_enabled: false
  libbpf_stats_enabled: false
  plugins_metrics_enabled: false
  jemalloc_stats_enabled: false
  convert_memory_to_mb: true
  include_empty_values: false
{{- end -}}
