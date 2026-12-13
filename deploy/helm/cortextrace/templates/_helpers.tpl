{{- define "cortextrace.name" -}}{{ .Release.Name }}-cortextrace{{- end -}}
{{- define "cortextrace.labels" -}}
app.kubernetes.io/name: cortextrace
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "cortextrace.selector" -}}
app.kubernetes.io/name: cortextrace
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "cortextrace.dbSelector" -}}
app.kubernetes.io/name: cortextrace-db
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "cortextrace.requireSecrets" -}}
{{- required "image.repository is required: build deploy/Dockerfile.server, push it to your registry and name it here" .Values.image.repository -}}
{{- required "serverSecretName is required: an existing Secret with keys kek and postgres-url (no default key or password is ever shipped)" .Values.serverSecretName -}}
{{- required "server.publicUrl is required, for example https://fleet.example.com:8443" .Values.server.publicUrl -}}
{{- if not .Values.server.hostnames }}{{ fail "server.hostnames is required: the names in the server certificate" }}{{ end -}}
{{- if and (gt (int .Values.server.replicaCount) 1) (or (not .Values.server.persistence.enabled) (ne .Values.server.persistence.accessMode "ReadWriteMany")) }}{{ fail "server.replicaCount above 1 needs server.persistence.enabled with accessMode ReadWriteMany: every pod must use the same device CA" }}{{ end -}}
{{- if not .Values.postgres.external }}{{ required "postgresSecretName is required: an existing Secret with key postgres-password" .Values.postgresSecretName }}{{ end -}}
{{- end -}}
