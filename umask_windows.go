package main

// setUmask does nothing: Windows has no umask, and access to the socket
// follows the ACL of its directory.
func setUmask(mask int) int {
	return 0
}
