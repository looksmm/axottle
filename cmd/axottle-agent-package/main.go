// Command axottle-agent-package emits the same bootstrap served by Core.
package main

import (
	"fmt"
	"os"

	"github.com/looksmm/axottle/packaging/agentupdates"
	"github.com/looksmm/axottle/packaging/siterecovery"
)

func main() {
	script := agentupdates.Script()
	if len(os.Args) == 2 && os.Args[1] == "node-tools" {
		script = "#!/bin/sh\nset -eu\n(\n" + siterecovery.Script() + ")\n(\n" + agentupdates.SourceScript() + ")\n"
	} else if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: axottle-agent-package [node-tools]")
		os.Exit(2)
	}
	if _, err := fmt.Print(script); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
