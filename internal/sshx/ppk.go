package sshx

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

// Error codes specific to key import.
const (
	CodeKeyPassphraseWrong = "SSH_KEY_PASSPHRASE_WRONG"
	CodeKeyUnsupported     = "SSH_KEY_UNSUPPORTED"
)

// IsPuTTYKey reports whether data looks like a PuTTY private key file.
func IsPuTTYKey(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n\ufeff"), []byte("PuTTY-User-Key-File-"))
}

// Limits keep a crafted file from causing excessive work.
const (
	ppkMaxLines       = 1000
	ppkMaxArgonMemory = 1 << 20 // KiB (1 GiB)
	ppkMaxArgonPasses = 1000
)

type ppkFile struct {
	version    int
	algorithm  string
	encryption string
	comment    string
	public     []byte
	private    []byte
	mac        []byte
	kdf        string
	memory     uint32
	passes     uint32
	threads    uint8
	salt       []byte
}

// ConvertPuTTYKey converts a PuTTY private key (format 2 or 3) into an
// OpenSSH private key in PEM form. If the PuTTY key is encrypted, the
// result is protected with the same passphrase, so the user keeps using
// the passphrase they know.
func ConvertPuTTYKey(data, passphrase []byte) ([]byte, error) {
	f, err := parsePPK(data)
	if err != nil {
		return nil, err
	}
	encrypted := f.encryption == "aes256-cbc"
	if encrypted && len(passphrase) == 0 {
		return nil, &Error{Code: CodeKeyPassphrase, Message: "the private key is protected by a passphrase"}
	}
	if !encrypted {
		passphrase = nil
	}
	priv, err := f.decrypt(passphrase)
	if err != nil {
		return nil, err
	}
	key, err := buildKey(f.algorithm, f.public, priv)
	if err != nil {
		return nil, err
	}
	var block *pem.Block
	if encrypted {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, f.comment, passphrase)
	} else {
		block, err = ssh.MarshalPrivateKey(key, f.comment)
	}
	if err != nil {
		return nil, &Error{Code: CodeKeyInvalid, Message: "the converted key could not be encoded", Err: err}
	}
	return pem.EncodeToMemory(block), nil
}

func invalidPPK(msg string) error {
	return &Error{Code: CodeKeyInvalid, Message: "PuTTY key file: " + msg}
}

func parsePPK(data []byte) (*ppkFile, error) {
	f := &ppkFile{}
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimLeft(data, "\ufeff")))
	sc.Buffer(make([]byte, 4096), 64<<10)
	lines := 0
	header := func() (string, string, error) {
		for sc.Scan() {
			lines++
			if lines > ppkMaxLines {
				return "", "", invalidPPK("too many lines")
			}
			line := strings.TrimRight(sc.Text(), "\r ")
			if line == "" {
				continue
			}
			k, v, ok := strings.Cut(line, ": ")
			if !ok {
				return "", "", invalidPPK("malformed header line")
			}
			return k, v, nil
		}
		return "", "", invalidPPK("unexpected end of file")
	}
	block := func(count string) ([]byte, error) {
		n, err := strconv.Atoi(count)
		if err != nil || n < 0 || n > ppkMaxLines {
			return nil, invalidPPK("invalid line count")
		}
		var sb strings.Builder
		for i := 0; i < n; i++ {
			if !sc.Scan() {
				return nil, invalidPPK("unexpected end of file")
			}
			lines++
			sb.WriteString(strings.TrimSpace(sc.Text()))
		}
		out, err := base64.StdEncoding.DecodeString(sb.String())
		if err != nil {
			return nil, invalidPPK("invalid base64 data")
		}
		return out, nil
	}

	k, v, err := header()
	if err != nil {
		return nil, err
	}
	switch k {
	case "PuTTY-User-Key-File-2":
		f.version = 2
	case "PuTTY-User-Key-File-3":
		f.version = 3
	case "PuTTY-User-Key-File-1":
		return nil, &Error{Code: CodeKeyUnsupported, Message: "PuTTY key format 1 is obsolete; re-save the key with a current PuTTYgen"}
	default:
		return nil, invalidPPK("unknown file version")
	}
	f.algorithm = v

	for {
		k, v, err := header()
		if err != nil {
			return nil, err
		}
		switch k {
		case "Encryption":
			f.encryption = v
		case "Comment":
			f.comment = v
		case "Public-Lines":
			if f.public, err = block(v); err != nil {
				return nil, err
			}
		case "Key-Derivation":
			f.kdf = v
		case "Argon2-Memory", "Argon2-Passes", "Argon2-Parallelism":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return nil, invalidPPK("invalid " + k)
			}
			switch k {
			case "Argon2-Memory":
				f.memory = uint32(n)
			case "Argon2-Passes":
				f.passes = uint32(n)
			default:
				if n == 0 || n > 255 {
					return nil, invalidPPK("invalid Argon2-Parallelism")
				}
				f.threads = uint8(n)
			}
		case "Argon2-Salt":
			if f.salt, err = hex.DecodeString(v); err != nil {
				return nil, invalidPPK("invalid Argon2-Salt")
			}
		case "Private-Lines":
			if f.private, err = block(v); err != nil {
				return nil, err
			}
		case "Private-MAC":
			if f.mac, err = hex.DecodeString(v); err != nil {
				return nil, invalidPPK("invalid Private-MAC")
			}
			return f, f.check()
		case "Private-Hash":
			return nil, &Error{Code: CodeKeyUnsupported, Message: "this PuTTY key uses an obsolete checksum; re-save it with a current PuTTYgen"}
		default:
			// Unknown headers are ignored for forward compatibility.
		}
	}
}

func (f *ppkFile) check() error {
	switch f.encryption {
	case "none", "aes256-cbc":
	default:
		return &Error{Code: CodeKeyUnsupported, Message: "unsupported PuTTY key encryption " + strconv.Quote(f.encryption)}
	}
	if len(f.public) == 0 || len(f.private) == 0 || len(f.mac) == 0 {
		return invalidPPK("missing key data")
	}
	if f.version == 3 && f.encryption != "none" {
		switch f.kdf {
		case "Argon2id", "Argon2i":
		case "Argon2d":
			return &Error{Code: CodeKeyUnsupported, Message: "PuTTY keys protected with Argon2d are not supported; re-save the key with the default settings (Argon2id)"}
		default:
			return &Error{Code: CodeKeyUnsupported, Message: "unsupported PuTTY key derivation " + strconv.Quote(f.kdf)}
		}
		if f.memory == 0 || f.memory > ppkMaxArgonMemory || f.passes == 0 || f.passes > ppkMaxArgonPasses || f.threads == 0 || len(f.salt) == 0 {
			return invalidPPK("invalid key derivation parameters")
		}
	}
	return nil
}

// decrypt returns the plaintext private blob after verifying the MAC.
func (f *ppkFile) decrypt(passphrase []byte) ([]byte, error) {
	var cipherKey, iv, macKey []byte
	var newMAC func() hash.Hash
	switch f.version {
	case 2:
		newMAC = sha1.New
		if f.encryption != "none" {
			cipherKey = append(sha1Seq(0, passphrase), sha1Seq(1, passphrase)...)[:32]
			iv = make([]byte, aes.BlockSize)
		}
		h := sha1.New()
		h.Write([]byte("putty-private-key-file-mac-key"))
		h.Write(passphrase)
		macKey = h.Sum(nil)
	case 3:
		newMAC = sha256.New
		if f.encryption != "none" {
			var out []byte
			if f.kdf == "Argon2i" {
				out = argon2.Key(passphrase, f.salt, f.passes, f.memory, f.threads, 80)
			} else {
				out = argon2.IDKey(passphrase, f.salt, f.passes, f.memory, f.threads, 80)
			}
			cipherKey, iv, macKey = out[:32], out[32:48], out[48:80]
		} else {
			macKey = []byte{}
		}
	}

	priv := append([]byte(nil), f.private...)
	if cipherKey != nil {
		if len(priv)%aes.BlockSize != 0 {
			return nil, invalidPPK("private data has an invalid length")
		}
		block, err := aes.NewCipher(cipherKey)
		if err != nil {
			return nil, err
		}
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(priv, priv)
	}

	var macData bytes.Buffer
	for _, part := range [][]byte{[]byte(f.algorithm), []byte(f.encryption), []byte(f.comment), f.public, priv} {
		binary.Write(&macData, binary.BigEndian, uint32(len(part)))
		macData.Write(part)
	}
	m := hmac.New(newMAC, macKey)
	m.Write(macData.Bytes())
	if subtle.ConstantTimeCompare(m.Sum(nil), f.mac) != 1 {
		if f.encryption != "none" {
			return nil, &Error{Code: CodeKeyPassphraseWrong, Message: "the key passphrase is incorrect"}
		}
		return nil, invalidPPK("integrity check failed (file damaged or modified)")
	}
	return priv, nil
}

func sha1Seq(n uint32, passphrase []byte) []byte {
	h := sha1.New()
	binary.Write(h, binary.BigEndian, n)
	h.Write(passphrase)
	return h.Sum(nil)
}

// wireReader reads SSH wire format values.
type wireReader struct {
	b   []byte
	err error
}

func (r *wireReader) str() []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < 4 {
		r.err = errors.New("truncated")
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) {
		r.err = errors.New("truncated")
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

func (r *wireReader) mpint() *big.Int { return new(big.Int).SetBytes(r.str()) }

func buildKey(algorithm string, public, private []byte) (crypto.PrivateKey, error) {
	pub := &wireReader{b: public}
	if string(pub.str()) != algorithm {
		return nil, invalidPPK("public key does not match the key type")
	}
	priv := &wireReader{b: private}
	var key crypto.PrivateKey
	switch algorithm {
	case "ssh-rsa":
		e, n := pub.mpint(), pub.mpint()
		d, p, q := priv.mpint(), priv.mpint(), priv.mpint()
		if pub.err != nil || priv.err != nil || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, invalidPPK("malformed RSA key")
		}
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
		if err := k.Validate(); err != nil {
			return nil, invalidPPK("inconsistent RSA key")
		}
		k.Precompute()
		key = k
	case "ssh-ed25519":
		pk, seed := pub.str(), priv.str()
		if pub.err != nil || priv.err != nil || len(pk) != ed25519.PublicKeySize || len(seed) != ed25519.SeedSize {
			return nil, invalidPPK("malformed Ed25519 key")
		}
		k := ed25519.NewKeyFromSeed(seed)
		if !bytes.Equal(k.Public().(ed25519.PublicKey), pk) {
			return nil, invalidPPK("inconsistent Ed25519 key")
		}
		key = k
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curves := map[string]elliptic.Curve{"nistp256": elliptic.P256(), "nistp384": elliptic.P384(), "nistp521": elliptic.P521()}
		name := string(pub.str())
		curve := curves[name]
		point := pub.str()
		d := priv.mpint()
		if pub.err != nil || priv.err != nil || curve == nil || "ecdsa-sha2-"+name != algorithm {
			return nil, invalidPPK("malformed ECDSA key")
		}
		x, y := elliptic.Unmarshal(curve, point) //nolint:staticcheck // point from a trusted-format file, validated below
		if x == nil {
			return nil, invalidPPK("malformed ECDSA public point")
		}
		k := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}
		cx, cy := curve.ScalarBaseMult(d.Bytes())
		if cx.Cmp(x) != 0 || cy.Cmp(y) != 0 {
			return nil, invalidPPK("inconsistent ECDSA key")
		}
		key = k
	case "ssh-dss":
		return nil, &Error{Code: CodeKeyUnsupported, Message: "DSA keys are insecure and not supported; please create an Ed25519 or RSA key"}
	default:
		return nil, &Error{Code: CodeKeyUnsupported, Message: fmt.Sprintf("unsupported key type %q", algorithm)}
	}
	return key, nil
}
