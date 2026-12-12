package repo

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"cloudbackupmanager/internal/remote"
)

// Walk calls fn for every manifest entry that is selected by prefixes
// (a prefix selects itself and everything below). No prefixes = all.
func (r *Repo) Walk(ctx context.Context, job, rp string, prefixes []string, fn func(*remote.Entry) error) error {
	db, err := r.OpenManifest(job, rp)
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT path, source_id, type, COALESCE(size, 0), COALESCE(mtime_ns, 0), COALESCE(mode, 0),
		COALESCE(uid, 0), COALESCE(gid, 0), COALESCE(username, ''), COALESCE(groupname, ''), COALESCE(symlink_target, ''),
		COALESCE(content_hash, ''), COALESCE(xattrs_json, ''), COALESCE(hardlink_id, '') FROM entries ORDER BY path`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var e remote.Entry
		var xattrs string
		if err := rows.Scan(&e.Path, &e.SourceID, &e.Type, &e.Size, &e.MtimeNs, &e.Mode, &e.UID, &e.GID, &e.User, &e.Group,
			&e.Link, &e.Hash, &xattrs, &e.Hardlink); err != nil {
			return err
		}
		if !selected(e.Path, prefixes) {
			continue
		}
		if xattrs != "" {
			json.Unmarshal([]byte(xattrs), &e.Xattrs)
		}
		if err := fn(&e); err != nil {
			return err
		}
	}
	return rows.Err()
}

func selected(p string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, pre := range prefixes {
		if p == pre || strings.HasPrefix(p, strings.TrimSuffix(pre, "/")+"/") {
			return true
		}
	}
	return false
}

// PackageStats describes a built restore package.
type PackageStats struct {
	Entries int64 `json:"entries"`
	Files   int64 `json:"files"`
	Bytes   int64 `json:"bytes"`
	Objects int64 `json:"objects"`
}

// BuildRestorePackage writes an encrypted restore package (tar, zstd, age)
// for the recipient generated on the target server: restore.json,
// entries.jsonl and – unless metadataOnly – every needed object once.
func (r *Repo) BuildRestorePackage(ctx context.Context, job, rp string, prefixes []string, plan remote.RestorePlan, recipient string,
	metadataOnly bool, w io.Writer) (*PackageStats, error) {
	rcpt, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, errors.New("invalid recipient from the target server")
	}
	if err := os.MkdirAll(filepath.Join(r.root, "temp"), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Join(r.root, "temp"), "entries-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	st := &PackageStats{}
	hashes := map[string]int64{}
	bw := bufio.NewWriter(tmp)
	enc := json.NewEncoder(bw)
	err = r.Walk(ctx, job, rp, prefixes, func(e *remote.Entry) error {
		st.Entries++
		if e.Type == "file" {
			st.Files++
			st.Bytes += e.Size
			hashes[e.Hash] = e.Size
		}
		return enc.Encode(e)
	})
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		return nil, err
	}
	aw, err := age.Encrypt(w, rcpt)
	if err != nil {
		return nil, err
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	raw, _ := json.Marshal(plan)
	if err := tarBytes(tw, "restore.json", raw); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := tarReader(tw, "entries.jsonl", tmp); err != nil {
		return nil, err
	}
	if !metadataOnly {
		list := make([]string, 0, len(hashes))
		for h := range hashes {
			list = append(list, h)
		}
		sort.Strings(list)
		for _, h := range list {
			f, err := r.OpenObject(job, h)
			if err != nil {
				return nil, &Error{Code: CodeMissingObject, Message: "object " + h[:12] + " cannot be read: " + err.Error()}
			}
			err = tarStream(tw, "objects/"+h, hashes[h], f)
			f.Close()
			if err != nil {
				return nil, err
			}
			st.Objects++
		}
	}
	for _, c := range []io.Closer{tw, zw, aw} {
		if err := c.Close(); err != nil {
			return nil, err
		}
	}
	return st, nil
}

func tarBytes(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// tarStream writes exactly size bytes from r as a regular file.
func tarStream(tw *tar.Writer, name string, size int64, r io.Reader) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
		return err
	}
	n, err := io.Copy(tw, io.LimitReader(r, size))
	if err == nil && n != size {
		err = errors.New("object shorter than recorded")
	}
	return err
}

func tarReader(tw *tar.Writer, name string, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), Typeflag: tar.TypeReg, ModTime: time.Now()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// Export formats.
var ExportFormats = map[string]string{"tar.zst": ".tar.zst", "tar.gz": ".tar.gz", "zip": ".zip"}

// Export writes a complete, self-contained archive of the selected part of
// a restore point: backup-manifest.json plus rootfs/<original path>.
// tar formats keep owner, mode, times, symlinks, hardlinks and
// extended attributes; zip keeps content and mode only.
func (r *Repo) Export(ctx context.Context, job, rp string, prefixes []string, format string, info map[string]any, w io.Writer) (*PackageStats, error) {
	// The manifest document is written first, so collect entries in a
	// temporary JSON Lines file and embed it as the "entries" array.
	if err := os.MkdirAll(filepath.Join(r.root, "temp"), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Join(r.root, "temp"), "export-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	st := &PackageStats{}
	bw := bufio.NewWriter(tmp)
	head, _ := json.Marshal(info)
	bw.Write(head[:len(head)-1])
	bw.WriteString(`,"entries":[`)
	first := true
	err = r.Walk(ctx, job, rp, prefixes, func(e *remote.Entry) error {
		if !first {
			bw.WriteByte(',')
		}
		first = false
		st.Entries++
		if e.Type == "file" {
			st.Files++
			st.Bytes += e.Size
		}
		raw, _ := json.Marshal(e)
		_, err := bw.Write(raw)
		return err
	})
	if err != nil {
		return nil, err
	}
	bw.WriteString("]}")
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if format == "zip" {
		return st, r.exportZip(ctx, job, rp, prefixes, tmp, w)
	}
	var cw io.WriteCloser
	if format == "tar.gz" {
		cw = gzip.NewWriter(w)
	} else {
		zw, err := zstd.NewWriter(w)
		if err != nil {
			return nil, err
		}
		cw = zw
	}
	tw := tar.NewWriter(cw)
	if err := tarReader(tw, "backup-manifest.json", tmp); err != nil {
		return nil, err
	}
	links := map[string]string{}
	err = r.Walk(ctx, job, rp, prefixes, func(e *remote.Entry) error {
		name := "rootfs" + e.Path
		h := &tar.Header{Name: name, Mode: int64(e.Mode), Uid: int(e.UID), Gid: int(e.GID), Uname: e.User, Gname: e.Group,
			ModTime: time.Unix(0, e.MtimeNs), Format: tar.FormatPAX}
		if len(e.Xattrs) > 0 {
			h.PAXRecords = map[string]string{}
			for k, v := range e.Xattrs {
				h.PAXRecords["SCHILY.xattr."+k] = string(v)
			}
		}
		switch e.Type {
		case "dir":
			h.Typeflag, h.Name = tar.TypeDir, name+"/"
			return tw.WriteHeader(h)
		case "symlink":
			h.Typeflag, h.Linkname = tar.TypeSymlink, e.Link
			return tw.WriteHeader(h)
		}
		if e.Hardlink != "" {
			if first, ok := links[e.Hardlink]; ok {
				h.Typeflag, h.Linkname = tar.TypeLink, first
				return tw.WriteHeader(h)
			}
			links[e.Hardlink] = name
		}
		f, err := r.OpenObject(job, e.Hash)
		if err != nil {
			return &Error{Code: CodeMissingObject, Message: "object for " + e.Path + " cannot be read"}
		}
		defer f.Close()
		h.Typeflag, h.Size = tar.TypeReg, e.Size
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return st, cw.Close()
}

func (r *Repo) exportZip(ctx context.Context, job, rp string, prefixes []string, manifest *os.File, w io.Writer) error {
	zw := zip.NewWriter(w)
	mw, err := zw.Create("backup-manifest.json")
	if err != nil {
		return err
	}
	if _, err := io.Copy(mw, manifest); err != nil {
		return err
	}
	err = r.Walk(ctx, job, rp, prefixes, func(e *remote.Entry) error {
		name := "rootfs" + e.Path
		switch e.Type {
		case "dir":
			_, err := zw.CreateHeader(&zip.FileHeader{Name: name + "/", Modified: time.Unix(0, e.MtimeNs)})
			return err
		case "symlink":
			return nil // not representable reliably; documented in backup-manifest.json
		}
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Unix(0, e.MtimeNs)}
		h.SetMode(os.FileMode(e.Mode & 0o777))
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		f, err := r.OpenObject(job, e.Hash)
		if err != nil {
			return &Error{Code: CodeMissingObject, Message: "object for " + e.Path + " cannot be read"}
		}
		defer f.Close()
		_, err = io.Copy(fw, f)
		return err
	})
	if err != nil {
		return err
	}
	return zw.Close()
}

// ExportPath returns the file of an export.
func (r *Repo) ExportPath(job, id, format string) string {
	return filepath.Join(r.JobDir(job), "exports", id+ExportFormats[format])
}
