//go:build !linux && !darwin

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "wgp2p runs on Linux and macOS only")
	os.Exit(1)
}
