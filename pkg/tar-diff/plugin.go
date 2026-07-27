package tardiff

// ContentDiffPlugin lets a caller supply format-aware binary diffing for
// specific files that tar-diff's built-in candidate detection excludes, or
// that a caller wants to handle specially (e.g. compressed content that
// generic binary diffing can't diff effectively). tar-diff has no
// knowledge of what a plugin actually does with the bytes; it just calls
// Diff and records the result under the plugin's Name, so tar-patch can
// dispatch to a matching plugin, by name, at apply time.
type ContentDiffPlugin interface {
	// Name identifies this plugin in the delta stream.
	Name() string
	// MayApply is a cheap, metadata-only pre-filter (e.g. by file
	// extension) used during candidate analysis, before any file content
	// is read.
	MayApply(basenames []string) bool
	// Diff produces a patch that turns oldData into newData. An error
	// means this plugin cannot handle this particular content even
	// though MayApply returned true (e.g. an unsupported container
	// variant); the caller falls back to storing newData whole.
	Diff(oldData, newData []byte) (patch []byte, err error)
}

// selectPlugin returns the first registered plugin willing to handle a
// file with the given names, or nil if none apply.
func selectPlugin(plugins []ContentDiffPlugin, basenames []string) ContentDiffPlugin {
	for _, p := range plugins {
		if p.MayApply(basenames) {
			return p
		}
	}
	return nil
}
