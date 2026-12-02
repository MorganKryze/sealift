package main

// imageRole is stamped at link time with -X main.imageRole: "collection" in
// the exporter image, "import" in the importer image. A build without the
// stamp, as go run and the tests, runs every role.
var imageRole string

// refusal says whether the image stamped with role must refuse args, and
// the message naming the image that runs them. It reads nothing but its
// arguments, so a refusal happens before any file or volume is opened.
func refusal(role string, args []string) (message string, refused bool) {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	switch role {
	case "collection":
		switch command {
		case "import", "import-server", "rollback-list":
			return "sealift: this image runs the collection role; sealift " + command + " runs from ghcr.io/morgankryze/sealift-import", true
		}
	case "import":
		switch command {
		case "import", "import-server", "rollback-list", "version":
		default:
			return "sealift: this image runs the import roles; the collection role runs from ghcr.io/morgankryze/sealift", true
		}
	}
	return "", false
}
