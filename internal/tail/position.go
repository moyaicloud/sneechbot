package tail

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// OffsetStore persists the read position so a restart resumes where it left
// off instead of re-reading (and re-reporting) or skipping lines.
type OffsetStore interface {
	GetKV(ctx context.Context, key string) (string, bool, error)
	SetKV(ctx context.Context, key, value string) error
}

// position is how far a log was read. The file is recognised by its content,
// the last bytes before Offset: rotating gives it another name, copying
// another inode, and the inode of a deleted file is soon used again.
type position struct {
	Offset int64  `json:"offset"`
	Sum    uint64 `json:"sum"`
	Inode  uint64 `json:"inode"` // decides while nothing was read yet
	// Time: everything that was written before it was read.
	Time time.Time `json:"time"`

	legacy bool // saved by an older version: only Offset and Inode are known
}

// sumLen is how many bytes before the offset identify a file.
const sumLen = 256

// before returns up to sumLen bytes before offset.
func before(f io.ReaderAt, offset int64) ([]byte, error) {
	b := make([]byte, min(offset, sumLen))
	if _, err := f.ReadAt(b, offset-int64(len(b))); err != nil && len(b) > 0 {
		return nil, err
	}
	return b, nil
}

func sum(b []byte) uint64 {
	h := fnv.New64a()
	h.Write(b)
	return h.Sum64()
}

// in reports whether f is the file p was saved for.
func (p position) in(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < p.Offset {
		return false
	}
	if p.legacy || p.Offset == 0 {
		return uint64(idOf(fi).ino) == p.Inode
	}
	b, err := before(f, p.Offset)
	return err == nil && sum(b) == p.Sum
}

// resume returns what to read, oldest first, given the open current file.
// Lines written since the last run can be in rotated files too.
func (r *reader) resume(ctx context.Context, current *os.File, missing bool) []part {
	pos, ok := r.load(ctx)
	r.since, r.upTo = r.Since, pos.Time
	if ok && pos.in(current) {
		return []part{{current, pos.Offset}}
	}
	fi, err := current.Stat()
	if !ok || pos.legacy || err != nil {
		if err != nil || r.FromStart || missing { // a file that appears later is all new
			return []part{{current, 0}}
		}
		r.upTo = r.Now()
		return []part{{current, fi.Size()}}
	}
	var parts []part
	found := false
	for _, old := range rotatedFiles(r.Path) {
		if os.SameFile(old.info, fi) {
			continue // the current file is a link to this one
		}
		f, err := os.Open(old.path)
		switch {
		case err != nil:
			r.Logger.Warn("cannot read rotated log file", "err", err)
		case pos.in(f): // the older ones were read before
			for _, p := range parts {
				p.file.Close()
			}
			parts, found = []part{{f, pos.Offset}}, true
		case found || old.info.ModTime().After(pos.Time):
			parts = append(parts, part{f, 0})
		default:
			f.Close()
		}
	}
	if !found {
		// Rotated several times and compressed, or deleted. Of what is
		// left, only lines written since then are new.
		r.since = pos.Time
	}
	return append(parts, part{current, 0})
}

// rotation is what logrotate appends to the name of a rotated file: ".1", or
// a date such as "-20261220".
var rotation = regexp.MustCompile(`[.-]\d[\d._-]*$`)

// RotatedFrom returns the name a log had before logrotate renamed it, or ""
// if path does not look like the name of a rotated log.
func RotatedFrom(path string) string {
	if i := rotation.FindStringIndex(filepath.Base(path)); i != nil {
		return path[:len(path)-len(filepath.Base(path))+i[0]]
	}
	return ""
}

// Compressed reports whether path is the name of a compressed file.
func Compressed(path string) bool {
	switch filepath.Ext(path) {
	case ".gz", ".xz", ".bz2", ".zst", ".lz4":
		return true
	}
	return false
}

type rotatedFile struct {
	path string
	info os.FileInfo
}

// rotatedFiles returns the rotated versions of path, such as auth.log.1,
// oldest first. Compressed ones are left out.
func rotatedFiles(path string) []rotatedFile {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil
	}
	var out []rotatedFile
	for _, e := range entries {
		p := filepath.Join(filepath.Dir(path), e.Name())
		if RotatedFrom(p) != filepath.Clean(path) {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			out = append(out, rotatedFile{p, fi})
		}
	}
	slices.SortFunc(out, func(a, b rotatedFile) int {
		return cmp.Or(a.info.ModTime().Compare(b.info.ModTime()), strings.Compare(b.path, a.path)) // .2 is older than .1
	})
	return out
}

func (r *reader) key() string { return "tail:" + r.Path }

func (r *reader) load(ctx context.Context) (position, bool) {
	if r.Offsets == nil {
		return position{}, false
	}
	v, ok, err := r.Offsets.GetKV(ctx, r.key())
	if err != nil || !ok {
		return position{}, false
	}
	var p position
	if json.Unmarshal([]byte(v), &p) == nil {
		return p, true
	}
	var dev uint64 // can change with every boot
	if _, err := fmt.Sscanf(v, "%d:%d:%d", &dev, &p.Inode, &p.Offset); err != nil {
		return position{}, false
	}
	p.legacy = true
	return p, true
}

// save stores the position, at most every few seconds unless force is set.
func (r *reader) save(force bool) {
	if r.Offsets == nil || r.file == nil || !force && time.Since(r.lastSave) < saveEvery {
		return
	}
	p := position{Offset: r.offset, Inode: uint64(r.id.ino), Time: r.upTo}
	if !r.discarding {
		p.Offset -= int64(len(r.partial)) // read that line again, from its start
	}
	if p.Offset == r.saved.Offset && p.Inode == r.saved.Inode {
		return
	}
	b, err := before(r.file, p.Offset)
	if err != nil {
		return // truncated a moment ago
	}
	p.Sum = sum(b)
	v, err := json.Marshal(p)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r.lastSave = time.Now()
	if err := r.Offsets.SetKV(ctx, r.key(), string(v)); err != nil {
		if !r.saveFailed { // once: with a full disk, this goes on for a while
			r.Logger.Warn("save tail offset", "path", r.Path, "err", err)
		}
		r.saveFailed = true
		return
	}
	r.saved, r.saveFailed = p, false
}
