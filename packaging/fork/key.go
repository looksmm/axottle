// Package fork provides the pinned public identity used for fork releases.
package fork

import _ "embed"

//go:embed release.pub
var PublicKey string
