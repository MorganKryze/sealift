#!/bin/sh
# Checks the exporter and the importer images built from the Dockerfile:
# what each holds, the user it runs as, and that each refuses the other's
# roles. Every check compares an exact output and exit code, so a command
# that never ran fails it. It needs no network, and it removes the
# containers, volumes and files it creates.
#
# Usage: sh scripts/image-check.sh <exporter-image> <importer-image>
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: sh scripts/image-check.sh <exporter-image> <importer-image>" >&2
	exit 2
fi
exporter=$1
importer=$2

exporter_refusal() {
	echo "sealift: this image runs the collection role; sealift $1 runs from ghcr.io/morgankryze/sealift-import"
}
importer_refusal="sealift: this image runs the import roles; the collection role runs from ghcr.io/morgankryze/sealift"
no_settings="sealift import-server: -settings is required"
rollback_usage="usage: sealift rollback-list <import.json>"

# Both images run on the importer's platform: docker run names it, so an
# image built for another architecture runs without a platform warning in
# its output, and a pair of two platforms fails.
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$importer" 2>&1) || {
	printf 'cannot inspect %s:\n%s\n' "$importer" "$platform" >&2
	exit 1
}
limit=120
runs=0
export_name="sealift-image-check-$$-export"
tmp=$(mktemp -d)
trap 'docker rm -fv "$export_name" >/dev/null 2>&1; rm -rf "$tmp"' EXIT

# run <docker run arguments...> sets out and code. The container gets no
# network and is removed after $limit seconds, so a role that starts a
# server instead of exiting fails its check instead of hanging the script.
run() {
	runs=$((runs + 1))
	name="sealift-image-check-$$-$runs"
	(
		trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
		sleep "$limit" &
		sleeper=$!
		wait "$sleeper"
		docker rm -f "$name" >/dev/null 2>&1
	) &
	watcher=$!
	code=0
	out=$(docker run --rm --name "$name" --network none --platform "$platform" "$@" 2>&1) || code=$?
	kill "$watcher" 2>/dev/null || true
	wait "$watcher" 2>/dev/null || true
}

# expect <id> <exit code> <output> <docker run arguments...> stops the
# script with the check's id, the command and what it got when the exit
# code or the output, stdout and stderr together, differs.
expect() {
	id=$1 want_code=$2 want_out=$3
	shift 3
	run "$@"
	if [ "$code" -ne "$want_code" ] || [ "$out" != "$want_out" ]; then
		printf '%s failed: docker run --rm --network none --platform %s %s\nwant exit %s and output:\n%s\ngot exit %s and output:\n%s\n' \
			"$id" "$platform" "$*" "$want_code" "$want_out" "$code" "$out" >&2
		exit 1
	fi
	echo "$id ok"
}

# expect_any_output is expect for a command whose output varies, such as a
# version: it wants the exit code and at least one character.
expect_any_output() {
	id=$1 want_code=$2
	shift 2
	run "$@"
	if [ "$code" -ne "$want_code" ] || [ -z "$out" ]; then
		printf '%s failed: docker run --rm --network none --platform %s %s\nwant exit %s and some output\ngot exit %s and output:\n%s\n' \
			"$id" "$platform" "$*" "$want_code" "$code" "$out" >&2
		exit 1
	fi
	echo "$id ok"
}

check_importer_has_no_toolchain() {
	# shellcheck disable=SC2016 # the container's shell expands $c
	expect importer-tools 0 "" --entrypoint sh "$importer" -c \
		'for c in node npm npx corepack yarn yarnpkg python3 uv pnpm trivy; do command -v "$c"; done; ls -d /usr/local/lib/node_modules /opt/yarn-* 2>/dev/null; true'
}

# Runs as root so that no directory the app user cannot read hides a file.
check_importer_has_no_setuid_file() {
	expect importer-setuid 0 "" --user 0:0 --entrypoint sh "$importer" -c \
		'find / -xdev -perm /6000 -type f'
}

check_importer_starts_without_capabilities() {
	expect importer-no-capability 2 "$no_settings" --cap-drop ALL --read-only "$importer" sealift import-server
	expect importer-no-capability 2 "$no_settings" --cap-drop ALL --read-only "$importer" /usr/local/bin/sealift import-server
}

check_importer_user() {
	expect importer-user 0 "uid=10000(app) gid=2000(data) groups=2000(data)" "$importer" id
}

check_importer_refuses_collection() {
	expect importer-refusal 2 "$importer_refusal" --cap-drop ALL "$importer" sealift
	expect importer-refusal 2 "$importer_refusal" --cap-drop ALL "$importer" sealift signing-key regenerate
	expect importer-refusal 2 "$importer_refusal" --cap-drop ALL "$importer" sealift -addr 0.0.0.0:8080
}

check_importer_version() {
	expect_any_output importer-version 0 "$importer" sealift version
}

check_importer_runs_rollback_list() {
	expect importer-rollback-list 2 "$rollback_usage" --cap-drop ALL --read-only "$importer" sealift rollback-list
}

check_importer_default_command() {
	expect importer-default 2 "$no_settings" "$importer"
}

# The start script refuses each import command in both spellings under
# --cap-drop ALL, before the capable binary would need its capability.
check_exporter_script_refuses_import_roles() {
	for command in import import-server rollback-list; do
		expect exporter-script-refusal 2 "$(exporter_refusal "$command")" --cap-drop ALL --read-only "$exporter" sealift "$command" /x
		expect exporter-script-refusal 2 "$(exporter_refusal "$command")" --cap-drop ALL --read-only "$exporter" /usr/local/bin/sealift "$command" /x
	done
}

check_exporter_binary_refuses_import_roles() {
	for command in import import-server rollback-list; do
		expect exporter-binary-refusal 2 "$(exporter_refusal "$command")" --entrypoint /usr/local/bin/sealift "$exporter" "$command" /x
	done
}

check_exporter_has_one_binary() {
	expect exporter-one-binary 0 "" --entrypoint sh "$exporter" -c 'test ! -e /usr/local/bin/sealift-import'
}

check_exporter_version() {
	expect_any_output exporter-version 0 "$exporter" sealift version
}

# capabilities <id> <image> sets caps to the number of files of the
# image that carry a security.capability attribute. Docker writes the
# attribute into the container's export as a PAX record, so a capable file
# counts wherever it sits. The export must hold the image's binary, so an
# empty or foreign file fails instead of counting zero.
capabilities() {
	id=$1
	docker create --name "$export_name" --platform "$platform" "$2" >/dev/null
	code=0
	docker export -o "$tmp/export.tar" "$export_name" || code=$?
	docker rm -v "$export_name" >/dev/null
	if [ "$code" -ne 0 ] || ! tar -tf "$tmp/export.tar" usr/local/bin/sealift >/dev/null; then
		printf '%s failed: docker export of %s exited %s or holds no usr/local/bin/sealift\n' "$id" "$2" "$code" >&2
		exit 1
	fi
	caps=$(grep -a -o 'SCHILY\.xattr\.security\.capability=' "$tmp/export.tar" | wc -l | tr -d ' ')
	rm -f "$tmp/export.tar"
}

# The exporter's binary carries the one capable file: seeing it proves the
# count reads the attribute on this Docker.
check_exporter_has_one_capable_file() {
	capabilities exporter-capability "$exporter"
	if [ "$caps" != 1 ]; then
		printf 'exporter-capability failed: %s files of %s carry security.capability, want 1\n' "$caps" "$exporter" >&2
		exit 1
	fi
	echo "exporter-capability ok"
}

check_importer_has_no_capable_file() {
	capabilities importer-capability "$importer"
	if [ "$caps" != 0 ]; then
		printf 'importer-capability failed: %s files of %s carry security.capability, want 0\n' "$caps" "$importer" >&2
		exit 1
	fi
	echo "importer-capability ok"
}

check_importer_size() {
	importer_size=$(docker image inspect --format '{{.Size}}' "$importer" 2>&1) || true
	exporter_size=$(docker image inspect --format '{{.Size}}' "$exporter" 2>&1) || true
	case "$importer_size$exporter_size" in
	'' | *[!0-9]*)
		printf 'size failed: docker image inspect --format {{.Size}}\nimporter %s, exporter %s\n' "$importer_size" "$exporter_size" >&2
		exit 1
		;;
	esac
	if [ $((2 * importer_size)) -gt "$exporter_size" ]; then
		printf 'size failed: twice the importer size %s exceeds the exporter size %s\n' "$importer_size" "$exporter_size" >&2
		exit 1
	fi
	echo "size ok: importer $importer_size bytes, exporter $exporter_size bytes"
}

check_importer_has_no_toolchain
check_importer_has_no_setuid_file
check_exporter_has_one_capable_file
check_importer_has_no_capable_file
check_importer_starts_without_capabilities
check_importer_user
check_importer_refuses_collection
check_importer_version
check_importer_runs_rollback_list
check_importer_default_command
check_exporter_script_refuses_import_roles
check_exporter_binary_refuses_import_roles
check_exporter_has_one_binary
check_exporter_version
check_importer_size
