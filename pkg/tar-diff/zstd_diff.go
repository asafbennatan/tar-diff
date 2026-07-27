package tardiff

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// zstdPatchDictID matches zstd --patch-from (raw dictionary id 0).
const zstdPatchDictID = 0

func zstdPatchFrom(oldData, newData []byte, compressionLevel int) ([]byte, error) {
	enc, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(compressionLevel)),
		zstd.WithEncoderDictRaw(zstdPatchDictID, oldData),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return nil, fmt.Errorf("create zstd patch encoder: %w", err)
	}
	defer enc.Close()

	return enc.EncodeAll(newData, nil), nil
}
