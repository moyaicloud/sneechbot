//go:build !unix

package tail

import "os"

// fileID is unavailable here; rotation is then only noticed as truncation.
type fileID struct{ dev, ino uint64 }

func idOf(os.FileInfo) fileID { return fileID{} }
