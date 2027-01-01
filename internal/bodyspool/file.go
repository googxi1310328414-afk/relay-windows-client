// Package bodyspool holds request data in encrypted temporary files.
package bodyspool

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"runtime"
)

// Each spill has its own in-memory key. The authenticated block number prevents
// a reordered block from being accepted on replay. Size comes from the request,
// never the file. Readers are independent so a retry cannot move another cursor.
const spillBlock = 64 << 10

type File struct {
	file     *os.File
	aead     cipher.AEAD
	unlinked bool
	size     int64
}

func (s *File) Name() string { return s.file.Name() }

func (s *File) Close() error {
	err := s.file.Close()
	if !s.unlinked {
		if removeErr := os.Remove(s.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			log.Print("bodyspool: encrypted request file cleanup failed")
			err = errors.Join(err, removeErr)
		}
	}
	return err
}

func Write(src io.Reader) (*File, int64, error) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, 0, err
	}
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		return nil, 0, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.CreateTemp("", "relay-req-private-*")
	if err != nil {
		return nil, 0, err
	}
	s := &File{file: f, aead: aead}
	// Unlink on POSIX before storing any bytes. A crash then closes the last
	// descriptor. Windows cleanup runs after Close.
	if runtime.GOOS != "windows" {
		s.unlinked = os.Remove(f.Name()) == nil
	}
	var total int64
	var buf bytes.Buffer
	buf.Grow(spillBlock)
	sealed := make([]byte, 0, spillBlock+aead.Overhead())
	for seq := uint64(0); ; seq++ {
		buf.Reset()
		n, err := io.Copy(&buf, io.LimitReader(src, spillBlock))
		if err != nil {
			_ = s.Close()
			return nil, 0, err
		}
		if n > 0 {
			aad := binary.BigEndian.AppendUint64(nil, seq)
			sealed = aead.Seal(sealed[:0], nil, buf.Bytes(), aad)
			if _, err = f.Write(sealed); err != nil {
				_ = s.Close()
				return nil, 0, err
			}
			total += n
		}
		if n < spillBlock {
			s.size = total
			return s, total, nil
		}
	}
}

type spillReader struct {
	s                 *File
	offset, remaining int64
	seq               uint64
	buf, plain        []byte
}

func (s *File) Reader() io.Reader {
	return &spillReader{s: s, remaining: s.size, buf: make([]byte, spillBlock+s.aead.Overhead())}
}

func (r *spillReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.plain) == 0 {
		if r.remaining == 0 {
			return 0, io.EOF
		}
		n := min(r.remaining, int64(spillBlock))
		enc := r.buf[:int(n)+r.s.aead.Overhead()]
		if _, err := r.s.file.ReadAt(enc, r.offset); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		aad := binary.BigEndian.AppendUint64(nil, r.seq)
		raw, err := r.s.aead.Open(enc[:0], nil, enc, aad)
		if err != nil {
			return 0, errors.New("bodyspool: invalid encrypted request block")
		}
		r.plain = raw
		r.remaining -= n
		r.offset += int64(len(enc))
		r.seq++
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}
