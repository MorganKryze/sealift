{{/* sealift.value takes (list "<key>" <value>) and returns the value, or fails naming the key. */}}
{{- define "sealift.value" -}}
{{- $key := index . 0 -}}
{{- $v := index . 1 -}}
{{- if not $v -}}
{{- fail (printf "%s is required" $key) -}}
{{- end -}}
{{- $s := toString $v -}}
{{- if regexMatch "<[a-zA-Z0-9-]+>" $s -}}
{{- fail (printf "%s still holds its placeholder %s" $key (regexFind "<[a-zA-Z0-9-]+>" $s)) -}}
{{- end -}}
{{- $s -}}
{{- end -}}

{{/* sealift.address takes (list "<key>" <value>) and returns the value as sealift.value does, or fails when it is not an http or https address. */}}
{{- define "sealift.address" -}}
{{- $s := include "sealift.value" . -}}
{{- if not (regexMatch "^(?i)https?://" $s) -}}
{{- fail (printf "%s must be an http or https address, got %s" (index . 0) $s) -}}
{{- end -}}
{{- $s -}}
{{- end -}}

{{/* sealift.signIn returns true unless ingress.auth.enabled is the boolean false. A null switch or a null auth block reads as true, since Helm drops a key set to null; any other value fails. */}}
{{- define "sealift.signIn" -}}
{{- $auth := default dict .Values.ingress.auth -}}
{{- $on := true -}}
{{- if not (kindIs "invalid" $auth.enabled) -}}
{{- if not (kindIs "bool" $auth.enabled) -}}
{{- fail "ingress.auth.enabled must be true or false" -}}
{{- end -}}
{{- $on = $auth.enabled -}}
{{- end -}}
{{- if $on }}true{{ end -}}
{{- end -}}

{{/* sealift.name is nameOverride when set, else the chart's name. Every object name and the app.kubernetes.io/name label derive from it. A null override reads as unset; a number or a boolean fails, so a typo cannot fall back to the chart's name and a new claim. */}}
{{- define "sealift.name" -}}
{{- $override := .Values.nameOverride -}}
{{- if not (or (kindIs "invalid" $override) (kindIs "string" $override)) -}}
{{- fail (printf "nameOverride must be a DNS label, got %v" $override) -}}
{{- end -}}
{{- if and $override (not (and (le (len $override) 63) (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $override))) -}}
{{- fail (printf "nameOverride must be a DNS label, got %s" $override) -}}
{{- end -}}
{{- default .Chart.Name $override | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "sealift.fullname" -}}
{{- $name := include "sealift.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "sealift.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "sealift.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "sealift.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sealift.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "sealift.publicKeyConfigMap" -}}
{{- if .Values.publicKey.existingConfigMap -}}
{{- .Values.publicKey.existingConfigMap -}}
{{- else -}}
{{- printf "%s-public-key" (include "sealift.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "sealift.caConfigMap" -}}
{{- if .Values.ca.existingConfigMap -}}
{{- .Values.ca.existingConfigMap -}}
{{- else -}}
{{- printf "%s-ca" (include "sealift.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "sealift.claimName" -}}
{{- default (include "sealift.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}

{{/* sealift.image is the image the pod runs, pinned by digest when one is given. */}}
{{- define "sealift.image" -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ end }}
{{- end -}}

{{/* sealift.publicKeySHA256 is the fingerprint the service shows: the sha256 of the key's DER encoding. */}}
{{- define "sealift.publicKeySHA256" -}}
{{- regexReplaceAll "-----[A-Z ]+-----|\\s" .Values.publicKey.pem "" | b64dec | sha256sum -}}
{{- end -}}

{{/* sealift.scan takes (list "<path>" <value>) and fails on a string with a <name> placeholder, naming its key. */}}
{{- define "sealift.scan" -}}
{{- $path := index . 0 -}}
{{- $v := index . 1 -}}
{{- $kind := kindOf $v -}}
{{- if eq $kind "map" -}}
{{- range $k, $x := $v -}}
{{- include "sealift.scan" (list (ternary $k (printf "%s.%s" $path $k) (eq $path "")) $x) -}}
{{- end -}}
{{- else if eq $kind "slice" -}}
{{- range $i, $x := $v -}}
{{- include "sealift.scan" (list (printf "%s[%d]" $path $i) $x) -}}
{{- end -}}
{{- else if eq $kind "string" -}}
{{- if regexMatch "<[a-zA-Z0-9-]+>" $v -}}
{{- fail (printf "%s still holds its placeholder %s" $path (regexFind "<[a-zA-Z0-9-]+>" $v)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
