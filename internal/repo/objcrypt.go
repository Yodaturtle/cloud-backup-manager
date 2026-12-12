package repo

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypted content objects: per-job data key, XChaCha20-
// Poly1305 in 64 KiB chunks (STREAM construction). The associated data
// binds every chunk to the object hash, its index and the final flag, so
// chunks cannot be reordered, truncated or moved to another object.
//
//	magic "CBMOBJ1\n" | 16-byte random nonce prefix | chunk... (plaintext + 16-byte tag)
const (
	objMagic     = "CBMOBJ1\n"
	objChunk     = 64 << 10
	objPrefixLen = 16
	objHeaderLen = len(objMagic) + objPrefixLen
)

// ErrObjectKey means an encrypted object cannot be read without its key.
var ErrObjectKey = errors.New("the object is encrypted and no key is available")

// KeyProvider returns the data key of a job, or nil if the job's objects
// are stored unencrypted.
type KeyProvider interface {
	JobKey(job string) ([]byte, error)
}

// EncryptedSize is the stored size of an encrypted object of plain bytes.
func EncryptedSize(plain int64) int64 {
	chunks := (plain + objChunk - 1) / objChunk
	if chunks == 0 {
		chunks = 1
	}
	return int64(objHeaderLen) + plain + chunks*chacha20poly1305.Overhead
}

func chunkNonce(prefix []byte, index uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSizeX)
	copy(n, prefix)
	binary.BigEndian.PutUint64(n[objPrefixLen:], index)
	return n
}

func chunkAAD(hash string, index uint64, final bool) []byte {
	aad := make([]byte, 0, len(hash)+9)
	aad = append(aad, hash...)
	aad = binary.BigEndian.AppendUint64(aad, index)
	if final {
		return append(aad, 1)
	}
	return append(aad, 0)
}

// encWriter encrypts a stream into w.
type encWriter struct {
	w    io.Writer
	aead interface {
		Seal(dst, nonce, plaintext, ad []byte) []byte
	}
	prefix []byte
	hash   string
	buf    []byte
	index  uint64
}

func newEncWriter(w io.Writer, key []byte, hash string) (*encWriter, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, objPrefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return nil, err
	}
	if _, err := w.Write(append([]byte(objMagic), prefix...)); err != nil {
		return nil, err
	}
	return &encWriter{w: w, aead: aead, prefix: prefix, hash: hash, buf: make([]byte, 0, objChunk)}, nil
}

func (e *encWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		// A full buffer is only sealed once more data follows, so the last
		// chunk can carry the final flag.
		if len(e.buf) == objChunk {
			if err := e.flush(false); err != nil {
				return 0, err
			}
		}
		n := copy(e.buf[len(e.buf):objChunk], p)
		e.buf = e.buf[:len(e.buf)+n]
		p = p[n:]
	}
	return total, nil
}

func (e *encWriter) flush(final bool) error {
	out := e.aead.Seal(nil, chunkNonce(e.prefix, e.index), e.buf, chunkAAD(e.hash, e.index, final))
	e.index++
	e.buf = e.buf[:0]
	_, err := e.w.Write(out)
	return err
}

// Close seals the final chunk.
func (e *encWriter) Close() error { return e.flush(true) }

// decReader decrypts an encrypted object.
type decReader struct {
	r    *bufio.Reader
	aead interface {
		Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	}
	prefix []byte
	hash   string
	index  uint64
	plain  []byte
	done   bool
	closer io.Closer
}

func (d *decReader) Read(p []byte) (int, error) {
	for len(d.plain) == 0 {
		if d.done {
			return 0, io.EOF
		}
		if err := d.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.plain)
	d.plain = d.plain[n:]
	return n, nil
}

func (d *decReader) next() error {
	chunk := make([]byte, objChunk+chacha20poly1305.Overhead)
	n, err := io.ReadFull(d.r, chunk)
	if err != nil && err != io.ErrUnexpectedEOF {
		if err == io.EOF {
			return errors.New("encrypted object is truncated")
		}
		return err
	}
	chunk = chunk[:n]
	// The chunk is final if nothing follows it.
	_, peekErr := d.r.Peek(1)
	final := peekErr == io.EOF
	plain, err := d.aead.Open(nil, chunkNonce(d.prefix, d.index), chunk, chunkAAD(d.hash, d.index, final))
	if err != nil {
		return errors.New("encrypted object failed authentication")
	}
	d.index++
	d.plain, d.done = plain, final
	return nil
}

func (d *decReader) Close() error { return d.closer.Close() }

// OpenObject returns the plaintext of an object. Unencrypted objects (older
// data or jobs without encryption) are returned as stored.
func (r *Repo) OpenObject(job, hash string) (io.ReadCloser, error) {
	f, err := os.Open(r.ObjectPath(job, hash))
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(f, objChunk+chacha20poly1305.Overhead)
	head, err := br.Peek(objHeaderLen)
	if err != nil || string(head[:len(objMagic)]) != objMagic {
		return struct {
			io.Reader
			io.Closer
		}{br, f}, nil
	}
	if r.keys == nil {
		f.Close()
		return nil, ErrObjectKey
	}
	key, err := r.keys.JobKey(job)
	if err != nil || key == nil {
		f.Close()
		return nil, ErrObjectKey
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		f.Close()
		return nil, err
	}
	prefix := append([]byte(nil), head[len(objMagic):]...)
	br.Discard(objHeaderLen)
	return &decReader{r: br, aead: aead, prefix: prefix, hash: hash, closer: f}, nil
}

// objectEncrypted reports whether a stored object uses the encrypted format.
func (r *Repo) objectEncrypted(job, hash string) bool {
	f, err := os.Open(r.ObjectPath(job, hash))
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(objMagic))
	_, err = io.ReadFull(f, head)
	return err == nil && string(head) == objMagic
}

// SetKeys enables encrypted objects for jobs that have a key.
func (r *Repo) SetKeys(k KeyProvider) { r.keys = k }

// EncryptObjects converts all unencrypted objects of a job (after a key
// was created). Every object is decrypted/hashed again before replacing
// it, so a failure never destroys data. Returns the number converted.
func (r *Repo) EncryptObjects(job string, key []byte, stop func() bool) (int64, error) {
	var converted int64
	base := r.JobDir(job) + "/objects/sha256"
	var walkErr error
	entries, _ := os.ReadDir(base)
	for _, a := range entries {
		sub, _ := os.ReadDir(base + "/" + a.Name())
		for _, b := range sub {
			objs, _ := os.ReadDir(base + "/" + a.Name() + "/" + b.Name())
			for _, o := range objs {
				if stop() {
					return converted, errors.New("stopped")
				}
				hash := o.Name()
				if len(hash) != 64 || r.objectEncrypted(job, hash) {
					continue
				}
				if err := r.encryptOne(job, hash, key); err != nil {
					walkErr = err
					continue
				}
				converted++
			}
		}
	}
	return converted, walkErr
}

func (r *Repo) encryptOne(job, hash string, key []byte) error {
	src := r.ObjectPath(job, hash)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(r.JobDir(job)+"/objects/tmp", "enc-")
	if err != nil {
		os.MkdirAll(r.JobDir(job)+"/objects/tmp", 0o700)
		if tmp, err = os.CreateTemp(r.JobDir(job)+"/objects/tmp", "enc-"); err != nil {
			return err
		}
	}
	defer os.Remove(tmp.Name())
	ew, err := newEncWriter(tmp, key, hash)
	if err == nil {
		_, err = io.Copy(ew, in)
	}
	if err == nil {
		err = ew.Close()
	}
	if err == nil {
		err = tmp.Sync()
	}
	tmp.Close()
	if err != nil {
		return err
	}
	// Check the new file decrypts to the right content before replacing.
	if err := checkEncrypted(tmp.Name(), key, hash); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), src)
}

func checkEncrypted(path string, key []byte, hash string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, objChunk+chacha20poly1305.Overhead)
	head := make([]byte, objHeaderLen)
	if _, err := io.ReadFull(br, head); err != nil || string(head[:len(objMagic)]) != objMagic {
		return errors.New("encrypted object header missing")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	d := &decReader{r: br, aead: aead, prefix: head[len(objMagic):], hash: hash, closer: f}
	h := sha256.New()
	if _, err := io.Copy(h, d); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != hash {
		return errors.New("encrypted object does not match its hash")
	}
	return nil
}
