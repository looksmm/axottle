// Command axottle-agent-package emits the same bootstrap served by Core.
package main

import (
	"fmt"
	"os"

	"github.com/looksmm/axottle/packaging/agentupdates"
)

func main() {
	if _, err := fmt.Print(agentupdates.Script()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
