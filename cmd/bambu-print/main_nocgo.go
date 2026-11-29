//go:build !(cgo && linux)

// bambu-print needs cgo on Linux to load libbambu_networking.so.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bambu-print: built without cgo; rebuild with CGO_ENABLED=1 on Linux")
	os.Exit(2)
}
