{{- define "visra.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "visra.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "visra.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "visra.labels" -}}
helm.sh/chart: {{ include "visra.chart" . }}
app.kubernetes.io/name: {{ include "visra.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "visra.selectorLabels" -}}
app.kubernetes.io/name: {{ include "visra.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "visra.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "visra.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "visra.secretEnv" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.databaseUrlKey }}
- name: DATABASE_READONLY_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.databaseReadOnlyUrlKey }}
- name: VISRA_TOKEN_SIGNING_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.tokenSigningKeyKey }}
{{- if .Values.existingSecret.readReplicaUrlsEnabled }}
- name: DATABASE_READ_REPLICA_URLS
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.readReplicaUrlsKey }}
{{- end }}
{{- if .Values.existingSecret.metricsTokenEnabled }}
- name: VISRA_METRICS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.metricsTokenKey }}
{{- end }}
{{- if .Values.existingSecret.aipApiKeyEnabled }}
- name: VISRA_AIP_API_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.aipApiKeyKey }}
{{- end }}
- name: VISRA_NODE_ID
  valueFrom:
    fieldRef:
      fieldPath: metadata.name
{{- end -}}
