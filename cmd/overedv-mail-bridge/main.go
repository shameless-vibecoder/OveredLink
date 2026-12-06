// SPDX-License-Identifier: MIT
package main

import (
	"fmt"
	"os"

	"github.com/shameless-vibecoder/OveredLink/internal/mailbridge"
)

func main() {
	if err := mailbridge.RunFromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, "overedv-mail-bridge:", err)
		os.Exit(1)
	}
}
