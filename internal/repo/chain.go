package repo

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
)

// hashSet is a compact set of SHA-256 object hashes.
type hashSet map[[32]byte]struct{}

func (r *Repo) manifestHashes(ctx context.Context, job, rp string) (hashSet, error) {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT content_hash FROM entries WHERE content_hash IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := hashSet{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		var k [32]byte
		if b, err := hex.DecodeString(h); err == nil && len(b) == 32 {
			copy(k[:], b)
			set[k] = struct{}{}
		}
	}
	return set, rows.Err()
}

// StoredBytes returns the space a restore point physically occupies in the
// repository when the restore points of a job are read as a chain: the
// on-disk size of the objects it references that its predecessor (prev,
// "" for the oldest point) does not reference, plus its own manifest and
// metadata. For the oldest point this is the size of a full backup; after
// retention removed the predecessor, the next point becomes the full
// backup and its value grows accordingly (synthetic full).
//
// Objects are shared by content, so the values of all points of a job add
// up to the job's object store size (apart from objects that are only
// referenced by non-adjacent points).
func (r *Repo) StoredBytes(ctx context.Context, job, rp, prev string) (int64, error) {
	cur, err := r.manifestHashes(ctx, job, rp)
	if err != nil {
		return 0, err
	}
	var before hashSet
	if prev != "" {
		if before, err = r.manifestHashes(ctx, job, prev); err != nil {
			return 0, err
		}
	}
	var total int64
	for k := range cur {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if _, ok := before[k]; ok {
			continue
		}
		if info, err := os.Stat(r.ObjectPath(job, hex.EncodeToString(k[:]))); err == nil {
			total += allocatedOrSize(info)
		}
	}
	// The restore point's own files (manifest, metadata, statistics).
	filepath.WalkDir(r.RestorePointDir(job, rp), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += allocatedOrSize(info)
			}
		}
		return nil
	})
	return total, nil
}

// allocatedOrSize prefers the file size: for the small object files of a
// repository the apparent size is the meaningful "archive size" and does
// not depend on the file system's block size.
func allocatedOrSize(info os.FileInfo) int64 { return info.Size() }

// EntryTypes looks up the types ("file", "dir", "symlink") of paths in a
// restore point's manifest; unknown paths are omitted.
func (r *Repo) EntryTypes(ctx context.Context, job, rp string, paths []string) map[string]string {
	out := map[string]string{}
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return out
	}
	defer db.Close()
	for _, p := range paths {
		var t string
		if db.QueryRowContext(ctx, `SELECT type FROM entries WHERE path = ?`, p).Scan(&t) == nil {
			out[p] = t
		}
	}
	return out
}
