package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/looksmm/axottle/internal/bridgecompile"
)

// Read a migration fixture on stdin so operator secrets need not be command
// arguments. The default report excludes all Xray credentials.
func previewBridge(args []string) error {
	flags := flag.NewFlagSet("preview-bridge", flag.ContinueOnError)
	output := flags.String("output", "", "save the candidate to a new private JSON file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	var b struct{ Graph, Profile json.RawMessage }
	data, err := io.ReadAll(io.LimitReader(os.Stdin, (24<<20)+1))
	if err != nil || len(data) > 24<<20 || json.Unmarshal(data, &b) != nil {
		return errors.New("invalid bridge input; expected graph and profile")
	}
	report, err := bridgecompile.Compile(b.Graph, b.Profile)
	if err != nil {
		return err
	}
	if *output != "" {
		f, err := os.OpenFile(*output, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(report.Config)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(*output)
			return fmt.Errorf("could not save candidate")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func prepareTransit() error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, (24<<20)+1))
	if err != nil || len(data) > 24<<20 {
		return errors.New("invalid transit input")
	}
	var spec bridgecompile.TransitSpec
	if json.Unmarshal(data, &spec) != nil {
		return errors.New("invalid transit spec")
	}
	draft, err := bridgecompile.PrepareTransit(spec)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(draft)
}
