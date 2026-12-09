// Package control holds what every control of .plumber.yaml has in common.
package control

// Toggle turns a control, or one of its checks, on or off. A control's
// configuration embeds it, so its enabled key sits next to the control's
// other keys.
type Toggle struct {
	// Enabled turns the control on.
	Enabled bool `json:"enabled"`
}

// On reports whether the control is turned on.
func (t Toggle) On() bool {
	return t.Enabled
}
