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

	patch, err := zstdPatchFrom(oldData, newData, 3)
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
