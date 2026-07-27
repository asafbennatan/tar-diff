package tardiff

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tarpatch "github.com/containers/tar-diff/pkg/tar-patch"
)

// roundTripPlugin is a trivial (non-compressing) ContentDiffPlugin used to
// exercise the diff/apply wiring: it XORs each byte against the old
// content so a broken wiring (wrong old bytes, wrong file opened) fails to
// reconstruct the original, rather than a pass-through that would succeed
// even if old data were never actually read.
type roundTripPlugin struct {
	name string
	ext  string
}

func (p *roundTripPlugin) Name() string { return p.name }

func (p *roundTripPlugin) MayApply(basenames []string) bool {
	for _, b := range basenames {
		if strings.HasSuffix(b, p.ext) {
			return true
		}
	}
	return false
}

func (p *roundTripPlugin) Diff(old, new []byte) ([]byte, error) {
	return xorWithOld(old, new), nil
}

func (p *roundTripPlugin) Apply(old, patch []byte) ([]byte, error) {
	return xorWithOld(old, patch), nil
}

func xorWithOld(old, data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		if len(old) > 0 {
			b ^= old[i%len(old)]
		}
		out[i] = b
	}
	return out
}

type decliningPlugin struct{ ext string }

func (p *decliningPlugin) Name() string { return "declining" }

func (p *decliningPlugin) MayApply(basenames []string) bool {
	for _, b := range basenames {
		if strings.HasSuffix(b, p.ext) {
			return true
		}
	}
	return false
}

func (p *decliningPlugin) Diff(old, new []byte) ([]byte, error) {
	return nil, errors.New("cannot handle this content")
}

func TestDiffApplyPluginBinaryDiff(t *testing.T) {
	oldContent := []byte("old xz-ish content that a generic differ would skip entirely")
	newContent := []byte("new xz-ish content that a generic differ would also skip too")

	oldTar, err := createTestTar([]tarEntry{{name: "module.ko.xz", typeflag: tar.TypeReg, data: oldContent}})
	if err != nil {
		t.Fatalf("create old tar: %v", err)
	}
	newTar, err := createTestTar([]tarEntry{{name: "module.ko.xz", typeflag: tar.TypeReg, data: newContent}})
	if err != nil {
		t.Fatalf("create new tar: %v", err)
	}

	wantNew, err := io.ReadAll(newTar)
	if err != nil {
		t.Fatalf("read new tar: %v", err)
	}
	if _, err := newTar.Seek(0, 0); err != nil {
		t.Fatalf("seek new tar: %v", err)
	}

	var delta bytes.Buffer
	options := NewOptions()
	plugin := &roundTripPlugin{name: "test-xz-plugin", ext: ".xz"}
	options.RegisterPlugin(plugin)

	if err := Diff([]io.ReadSeeker{oldTar}, newTar, &delta, options); err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if delta.Len() == 0 {
		t.Fatal("expected non-empty delta")
	}

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "module.ko.xz"), oldContent, 0o644); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	var reconstructed bytes.Buffer
	ds := tarpatch.NewFilesystemDataSource(tmpDir)
	defer func() { _ = ds.Close() }()

	if err := tarpatch.ApplyWithPlugins(&delta, ds, &reconstructed, plugin); err != nil {
		t.Fatalf("ApplyWithPlugins failed: %v", err)
	}
	if !bytes.Equal(reconstructed.Bytes(), wantNew) {
		t.Fatalf("reconstructed tar mismatch (%d vs %d bytes)", reconstructed.Len(), len(wantNew))
	}
}

func TestDiffPluginFailureFallsBackToWholeFile(t *testing.T) {
	oldContent := []byte("old xz-ish content that the declining plugin will refuse")
	newContent := []byte("new xz-ish content that the declining plugin will refuse too")

	oldTar, err := createTestTar([]tarEntry{{name: "module.ko.xz", typeflag: tar.TypeReg, data: oldContent}})
	if err != nil {
		t.Fatalf("create old tar: %v", err)
	}
	newTar, err := createTestTar([]tarEntry{{name: "module.ko.xz", typeflag: tar.TypeReg, data: newContent}})
	if err != nil {
		t.Fatalf("create new tar: %v", err)
	}

	wantNew, err := io.ReadAll(newTar)
	if err != nil {
		t.Fatalf("read new tar: %v", err)
	}
	if _, err := newTar.Seek(0, 0); err != nil {
		t.Fatalf("seek new tar: %v", err)
	}

	var delta bytes.Buffer
	options := NewOptions()
	options.RegisterPlugin(&decliningPlugin{ext: ".xz"})

	if err := Diff([]io.ReadSeeker{oldTar}, newTar, &delta, options); err != nil {
		t.Fatalf("Diff failed: %v", err)
	}

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "module.ko.xz"), oldContent, 0o644); err != nil {
		t.Fatalf("write source file: %v", err)
	}

	// No plugin needs to be registered on apply: a declined diff falls
	// back to plain content storage, so the legacy Apply (no plugins)
	// must still be able to reconstruct it.
	var reconstructed bytes.Buffer
	ds := tarpatch.NewFilesystemDataSource(tmpDir)
	defer func() { _ = ds.Close() }()

	if err := tarpatch.Apply(&delta, ds, &reconstructed); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !bytes.Equal(reconstructed.Bytes(), wantNew) {
		t.Fatalf("reconstructed tar mismatch (%d vs %d bytes)", reconstructed.Len(), len(wantNew))
	}
}

func TestSelectPlugin(t *testing.T) {
	xzPlugin := &roundTripPlugin{name: "xz", ext: ".xz"}
	bz2Plugin := &roundTripPlugin{name: "bz2", ext: ".bz2"}
	plugins := []ContentDiffPlugin{xzPlugin, bz2Plugin}

	if got := selectPlugin(plugins, []string{"file.xz"}); got != xzPlugin {
		t.Errorf("expected xzPlugin for .xz, got %v", got)
	}
	if got := selectPlugin(plugins, []string{"file.bz2"}); got != bz2Plugin {
		t.Errorf("expected bz2Plugin for .bz2, got %v", got)
	}
	if got := selectPlugin(plugins, []string{"file.txt"}); got != nil {
		t.Errorf("expected no plugin for .txt, got %v", got)
	}
	if got := selectPlugin(nil, []string{"file.xz"}); got != nil {
		t.Errorf("expected no plugin with an empty plugin list, got %v", got)
	}
}
