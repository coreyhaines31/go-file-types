//go:build !unix

package main

import "os"

// openNonBlocking opens path for reading.
func openNonBlocking(path string) (*os.File, error) {
	return os.Open(path)
}
