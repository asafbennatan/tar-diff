package tardiff

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	tarpatch "github.com/containers/tar-diff/pkg/tar-patch"
	"github.com/klauspost/compress/zstd"
)

func TestZstdPatchFromRoundTrip(t *testing.T) {
	oldData := []byte("The quick brown fox jumps over the lazy dog")
	newData := []byte("The quick red fox runs over the lazy cat")

	window, err := zstdWindowSize(len(oldData), 0)
	if err != nil {
		t.Fatalf("zstdWindowSize failed: %v", err)
	}
	patch, err := zstdPatchFrom(oldData, newData, 3, window)
	if err != nil {
		t.Fatalf("zstdPatchFrom failed: %v", err)
	}
	if len(patch) == 0 {
		t.Fatal("expected non-empty patch")
	}

	dec, err := zstd.NewReader(nil, zstd.WithDecoderDictRaw(zstdPatchDictID, oldData))
	if err != nil {
		t.Fatalf("create decoder: %v", err)
	}
	defer dec.Close()

	got, err := dec.DecodeAll(patch, nil)
	if err != nil {
		t.Fatalf("DecodeAll failed: %v", err)
	}
	if !bytes.Equal(got, newData) {
		t.Fatalf("round-trip mismatch:\n got %q\nwant %q", got, newData)
	}
}

func TestDiffApplyZstdBinaryDiff(t *testing.T) {
	oldEntries := []tarEntry{
		{name: "file.txt", typeflag: tar.TypeReg, data: []byte("The quick brown fox jumps over the lazy dog")},
	}
	oldTar, err := createTestTar(oldEntries)
	if err != nil {
		t.Fatalf("create old tar: %v", err)
	}

	newEntries := []tarEntry{
		{name: "file.txt", typeflag: tar.TypeReg, data: []byte("The quick red fox runs over the lazy cat")},
	}
	newTar, err := createTestTar(newEntries)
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
	options.SetBinaryDiffMethod(BinaryDiffZstd)

	if err := Diff([]io.ReadSeeker{oldTar}, newTar, &delta, options); err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if delta.Len() == 0 {
		t.Fatal("expected non-empty delta")
	}

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "file.txt"), oldEntries[0].data, 0o644); err != nil {
		t.Fatalf("write source file: %v", err)
	}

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

func TestOptionsSetBinaryDiffMethod(t *testing.T) {
	options := NewOptions()
	if options.binaryDiffMethod != BinaryDiffBsdiff {
		t.Fatalf("expected default BinaryDiffBsdiff, got %v", options.binaryDiffMethod)
	}

	options.SetBinaryDiffMethod(BinaryDiffZstd)
	if options.binaryDiffMethod != BinaryDiffZstd {
		t.Fatalf("expected BinaryDiffZstd, got %v", options.binaryDiffMethod)
	}
}

func TestZstdDiffOptionDefaults(t *testing.T) {
	options := NewOptions()
	if options.zstdDiffLevel != -1 {
		t.Fatalf("expected zstdDiffLevel -1, got %d", options.zstdDiffLevel)
	}
	if options.effectiveZstdDiffLevel() != options.compressionLevel {
		t.Fatalf("expected effective level %d, got %d", options.compressionLevel, options.effectiveZstdDiffLevel())
	}
	if !options.zstdDiffFallbackRaw {
		t.Fatal("expected zstdDiffFallbackRaw default true")
	}

	options.SetZstdDiffLevel(9)
	if options.effectiveZstdDiffLevel() != 9 {
		t.Fatalf("expected effective level 9, got %d", options.effectiveZstdDiffLevel())
	}
}

func TestZstdWindowSize(t *testing.T) {
	w, err := zstdWindowSize(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if w < 100 {
		t.Fatalf("auto window %d smaller than source", w)
	}
	if w&(w-1) != 0 {
		t.Fatalf("auto window %d not power of two", w)
	}

	w, err = zstdWindowSize(100, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if w != 1<<20 {
		t.Fatalf("got window %d, want %d", w, 1<<20)
	}
}
