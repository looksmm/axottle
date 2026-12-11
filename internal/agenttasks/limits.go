package agenttasks

// EnvelopeLimit includes the ID, kind, escaped payload and the encoder's newline.
func EnvelopeLimit(kind string) int {
	switch kind {
	case "decoy.install":
		return MaxEnvelope
	case "webserver.config":
		return 2 << 20
	default:
		return 64 << 10
	}
}

const MaxEnvelope = 12 << 20
