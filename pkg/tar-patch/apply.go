// Package tarpatch provides functionality for applying binary patches to tar archives.
package tarpatch

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/containers/tar-diff/pkg/protocol"
	"github.com/klauspost/compress/zstd"
)

const (
	// maxFilenameSize prevents DoS attacks via excessively long filenames
	maxFilenameSize = 4 * 1024 // 4KB limit for filenames
	// maxAddDataSize prevents DoS attacks via excessive memory allocation for AddData operations
	maxAddDataSize = 100 * 1024 * 1024 // 100MB limit for AddData operations
	// maxZstdDictPayloadSize limits compressed zstd dictionary-patch payloads
	maxZstdDictPayloadSize = 100 * 1024 * 1024 // 100MB
	// maxZstdDictSourceSize limits source file size read as a raw dictionary
	maxZstdDictSourceSize = 256 * 1024 * 1024 // 256MB
	// maxPluginPatchPayloadSize limits a named-plugin patch payload
	maxPluginPatchPayloadSize = 100 * 1024 * 1024 // 100MB
	// maxPluginPatchSourceSize limits source file size read for a plugin patch
	maxPluginPatchSourceSize = 256 * 1024 * 1024 // 256MB
	// maxPluginNameSize limits the plugin name embedded in a patch op
	maxPluginNameSize = 256
)

// ContentDiffPlugin is the apply-side counterpart of a tar-diff
// ContentDiffPlugin: it reverses a patch produced by that plugin's Diff,
// looked up by the Name recorded in the delta stream at diff time.
type ContentDiffPlugin interface {
	Name() string
	Apply(oldData, patch []byte) (newData []byte, err error)
}

// DataSource provides an interface for reading data during patch application.
type DataSource interface {
	io.ReadSeeker
	io.Closer
	SetCurrentFile(file string) error
}

// FilesystemDataSource implements DataSource by reading from filesystem files.
type FilesystemDataSource struct {
	basePath    string
	currentFile *os.File
}

// NewFilesystemDataSource creates a new FilesystemDataSource with the specified base path.
func NewFilesystemDataSource(basePath string) *FilesystemDataSource {
	return &FilesystemDataSource{
		basePath:    basePath,
		currentFile: nil,
	}
}

// Close closes the current file if one is open.
func (f *FilesystemDataSource) Close() error {
	if f.currentFile != nil {
		err := f.currentFile.Close()
		f.currentFile = nil

		if err != nil {
			return err
		}
	}
	return nil
}

func (f *FilesystemDataSource) Read(data []byte) (n int, err error) {
	if f.currentFile == nil {
		return 0, fmt.Errorf("no current file set")
	}
	return f.currentFile.Read(data)
}

// SetCurrentFile opens the specified file for reading.
func (f *FilesystemDataSource) SetCurrentFile(file string) error {
	if f.currentFile != nil {
		err := f.currentFile.Close()
		if err != nil {
			// Don't nil out currentFile if close fails
			return fmt.Errorf("failed to close current file: %w", err)
		}
		f.currentFile = nil
	}
	currentFile, err := os.Open(filepath.Join(f.basePath, file))
	if err != nil {
		return err
	}
	f.currentFile = currentFile
	return nil
}

// Seek changes the read position in the current file.
func (f *FilesystemDataSource) Seek(offset int64, whence int) (int64, error) {
	if f.currentFile == nil {
		return 0, fmt.Errorf("no current file set")
	}
	return f.currentFile.Seek(offset, whence)
}

// Apply applies a binary patch from a delta reader to produce output using
// the data source. It cannot resolve patches produced by a
// ContentDiffPlugin; use ApplyWithPlugins for deltas that may contain them.
func Apply(delta io.Reader, dataSource DataSource, dst io.Writer) error {
	return ApplyWithPlugins(delta, dataSource, dst)
}

// ApplyWithPlugins is Apply, additionally dispatching named-plugin patch
// ops to a matching plugin by Name(). A patch op whose name doesn't match
// any provided plugin is an error.
func ApplyWithPlugins(delta io.Reader, dataSource DataSource, dst io.Writer, plugins ...ContentDiffPlugin) error {
	buf := make([]byte, len(protocol.DeltaHeader))
	_, err := io.ReadFull(delta, buf)
	if err != nil {
		return err
	}
	if !bytes.Equal(buf, protocol.DeltaHeader[:]) {
		return fmt.Errorf("invalid delta format")
	}

	decoder, err := zstd.NewReader(delta)
	if err != nil {
		return err
	}
	defer decoder.Close()

	r := bufio.NewReader(decoder)

	for {
		op, err := r.ReadByte()
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}

		size, err := binary.ReadUvarint(r)
		if err != nil {
			return err
		}

		switch op {
		case protocol.DeltaOpData:
			_, err = io.CopyN(dst, r, int64(size))
			if err != nil {
				return err
			}
		case protocol.DeltaOpOpen:
			// Validate filename size to prevent DoS attacks
			if size > maxFilenameSize {
				return fmt.Errorf("filename size %d exceeds maximum allowed %d", size, maxFilenameSize)
			}
			nameBytes := make([]byte, size)
			_, err = io.ReadFull(r, nameBytes)
			if err != nil {
				return err
			}
			name := string(nameBytes)
			cleanName := protocol.CleanPath(name)
			if len(cleanName) == 0 {
				return fmt.Errorf("invalid source name '%v' in tar-diff", name)
			}
			err := dataSource.SetCurrentFile(cleanName)
			if err != nil {
				return err
			}
		case protocol.DeltaOpCopy:
			_, err = io.CopyN(dst, dataSource, int64(size))
			if err != nil {
				return err
			}
		case protocol.DeltaOpAddData:
			// Validate AddData size to prevent DoS attacks via excessive memory allocation
			if size > maxAddDataSize {
				return fmt.Errorf("AddData operation size %d exceeds maximum allowed %d", size, maxAddDataSize)
			}
			addBytes := make([]byte, size)
			_, err = io.ReadFull(r, addBytes)
			if err != nil {
				return err
			}

			addBytes2 := make([]byte, size)
			_, err = io.ReadFull(dataSource, addBytes2)
			if err != nil {
				return err
			}

			for i := uint64(0); i < size; i++ {
				addBytes[i] += addBytes2[i]
			}
			if _, err := dst.Write(addBytes); err != nil {
				return err
			}

		case protocol.DeltaOpSeek:
			_, err = dataSource.Seek(int64(size), io.SeekStart)
			if err != nil {
				return err
			}
		case protocol.DeltaOpZstdDict:
			if err := applyZstdDict(r, dataSource, dst, size); err != nil {
				return err
			}
		case protocol.DeltaOpPluginData:
			if err := applyPluginPatch(r, dataSource, dst, size, plugins); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected delta op %d", op)
		}
	}

	return nil
}

func applyPluginPatch(r io.Reader, dataSource DataSource, dst io.Writer, size uint64, plugins []ContentDiffPlugin) error {
	if size > maxPluginPatchPayloadSize {
		return fmt.Errorf("plugin patch payload size %d exceeds maximum allowed %d", size, maxPluginPatchPayloadSize)
	}

	lr := io.LimitReader(r, int64(size))
	br := bufio.NewReader(lr)

	nameLen, err := binary.ReadUvarint(br)
	if err != nil {
		return fmt.Errorf("reading plugin name length: %w", err)
	}
	if nameLen > maxPluginNameSize {
		return fmt.Errorf("plugin name size %d exceeds maximum allowed %d", nameLen, maxPluginNameSize)
	}
	nameBytes := make([]byte, nameLen)
	if _, err := io.ReadFull(br, nameBytes); err != nil {
		return fmt.Errorf("reading plugin name: %w", err)
	}
	name := string(nameBytes)

	var plugin ContentDiffPlugin
	for _, p := range plugins {
		if p.Name() == name {
			plugin = p
			break
		}
	}
	if plugin == nil {
		return fmt.Errorf("no plugin registered for name %q", name)
	}

	patch, err := io.ReadAll(br)
	if err != nil {
		return fmt.Errorf("reading plugin patch bytes: %w", err)
	}

	if _, err := dataSource.Seek(0, io.SeekStart); err != nil {
		return err
	}
	oldData, err := io.ReadAll(io.LimitReader(dataSource, maxPluginPatchSourceSize+1))
	if err != nil {
		return err
	}
	if len(oldData) > maxPluginPatchSourceSize {
		return fmt.Errorf("plugin patch source size exceeds maximum allowed %d", maxPluginPatchSourceSize)
	}

	newData, err := plugin.Apply(oldData, patch)
	if err != nil {
		return fmt.Errorf("plugin %q apply: %w", name, err)
	}

	_, err = dst.Write(newData)
	return err
}

func applyZstdDict(r io.Reader, dataSource DataSource, dst io.Writer, size uint64) error {
	if size > maxZstdDictPayloadSize {
		return fmt.Errorf("ZstdDict payload size %d exceeds maximum allowed %d", size, maxZstdDictPayloadSize)
	}

	frame := make([]byte, size)
	if _, err := io.ReadFull(r, frame); err != nil {
		return err
	}

	if _, err := dataSource.Seek(0, io.SeekStart); err != nil {
		return err
	}

	dict, err := io.ReadAll(io.LimitReader(dataSource, int64(maxZstdDictSourceSize)+1))
	if err != nil {
		return err
	}
	if len(dict) > maxZstdDictSourceSize {
		return fmt.Errorf("ZstdDict source size exceeds maximum allowed %d", maxZstdDictSourceSize)
	}

	decoder, err := zstd.NewReader(nil, zstd.WithDecoderDictRaw(0, dict), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return err
	}
	defer decoder.Close()

	out, err := decoder.DecodeAll(frame, nil)
	if err != nil {
		return fmt.Errorf("ZstdDict decompress: %w", err)
	}

	_, err = dst.Write(out)
	return err
}
