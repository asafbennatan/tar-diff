package tardiff

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// zstdPatchDictID matches zstd --patch-from (raw dictionary id 0).
const zstdPatchDictID = 0

func zstdPatchFrom(oldData, newData []byte, compressionLevel int, windowSize int) ([]byte, error) {
	level := zstd.EncoderLevelFromZstd(compressionLevel)
	// klauspost's SpeedBestCompression encoder ignores dictionaries; use the
	// strongest dict-aware level instead (roughly zstd 7-8).
	if level == zstd.SpeedBestCompression {
		level = zstd.SpeedBetterCompression
	}

	opts := []zstd.EOption{
		zstd.WithEncoderLevel(level),
		zstd.WithEncoderDictRaw(zstdPatchDictID, oldData),
		zstd.WithEncoderConcurrency(1),
		// Required so analyzers can recover output size without decompressing.
		zstd.WithSingleSegment(true),
	}
	if windowSize > 0 {
		opts = append(opts, zstd.WithWindowSize(windowSize))
	}

	enc, err := zstd.NewWriter(nil, opts...)
	if err != nil {
		return nil, fmt.Errorf("create zstd patch encoder: %w", err)
	}
	defer enc.Close()

	return enc.EncodeAll(newData, nil), nil
}

// zstdWindowSize picks a power-of-two window large enough for the source
// dictionary (old file), capped at zstd.MaxWindowSize. configuredBytes 0 means auto.
func zstdWindowSize(oldLen, configuredBytes int) (int, error) {
	if configuredBytes > 0 {
		if configuredBytes < zstd.MinWindowSize || configuredBytes > zstd.MaxWindowSize {
			return 0, fmt.Errorf("zstd diff window %d out of range [%d, %d]", configuredBytes, zstd.MinWindowSize, zstd.MaxWindowSize)
		}
		if configuredBytes&(configuredBytes-1) != 0 {
			return 0, fmt.Errorf("zstd diff window %d must be a power of two", configuredBytes)
		}
		return configuredBytes, nil
	}

	need := oldLen
	if need < zstd.MinWindowSize {
		return zstd.MinWindowSize, nil
	}
	if need > zstd.MaxWindowSize {
		return zstd.MaxWindowSize, nil
	}

	// next power of two >= need
	w := zstd.MinWindowSize
	for w < need {
		w <<= 1
	}
	return w, nil
}
