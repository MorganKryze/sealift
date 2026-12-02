#!/bin/sh
# The import roles run from ghcr.io/morgankryze/sealift-import. The binary
# refuses them too, but it carries file capabilities, so under
# --cap-drop ALL the kernel refuses to start it and the operator would read
# "operation not permitted" instead of the image to use.
case "${1:-}" in
sealift | /usr/local/bin/sealift)
	case "${2:-}" in
	import | import-server | rollback-list)
		echo "sealift: this image runs the collection role; sealift $2 runs from ghcr.io/morgankryze/sealift-import" >&2
		exit 2
		;;
	esac
	;;
esac
# HOME sits under the data volume so pnpm and Trivy, run as tools, and the
# server, run as app, write their caches to a directory both can reach.
# The volume can be empty on a first run, so this creates it every start
# instead of relying on the image layer, which a bind mount never sees.
set -e
mkdir -p "$HOME"
chmod 2775 "$HOME"
exec "$@"
