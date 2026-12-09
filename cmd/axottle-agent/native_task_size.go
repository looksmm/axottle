package main

import (
	"encoding/json"
	"errors"
	"io"
)

const nativeSiteEnvelopeLimit = 12 << 20
const nativeSmallEnvelopeLimit = 64 << 10

// Static sites carry their bundle inline. Other stable tasks keep the smaller bound.
func readTaskEnvelope(in io.Reader) (productionTask, error) {
	var t productionTask
	raw, err := io.ReadAll(io.LimitReader(in, nativeSiteEnvelopeLimit+1))
	if err != nil || len(raw) > nativeSiteEnvelopeLimit {
		return t, errors.New("oversized or incomplete task")
	}
	if json.Unmarshal(raw, &t) != nil || !nativeTaskID.MatchString(t.ID) || len(t.Payload) == 0 {
		return productionTask{}, errors.New("invalid task envelope")
	}
	if t.Kind == "webserver.config" && len(raw) <= 2<<20 {
		return t, nil
	}
	if len(raw) > nativeSmallEnvelopeLimit && t.Kind != "decoy.install" {
		return productionTask{}, errors.New("task exceeds 64 KiB")
	}
	return t, nil
}
