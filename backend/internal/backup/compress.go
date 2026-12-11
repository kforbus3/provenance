package backup

import (
	"bufio"
	"compress/gzip"
	"io"
)

// dumpCompression is the pg_dump -Z level backups are written with. A plain-format
// dump with a compression level is the whole SQL script gzipped, exactly as if it
// had been piped through gzip, so a backup is still restorable with stock tools:
// openssl decrypts it and `gzip -dcf` turns it back into SQL (-f passes an older,
// uncompressed backup through unchanged, so one command reads both).
//
// The backups used to be plain SQL. Production's were 2.3 GB each, seven kept, on
// the same 92 GB disk as the database they protect -- 16 GB, the largest single use
// of that disk -- for a dump that gzips to 305 MB.
const dumpCompression = "6"

// sqlReader reads a decrypted backup as SQL, whichever kind it is: gzip (every backup
// written since compression was added) or plain SQL (every backup before).
//
// The kind is decided on the first Read, not when the reader is made. A restore hands
// this to psql as its stdin before the decryptor has started, and looking at the first
// bytes then would wait forever for output that cannot come yet.
type sqlReader struct {
	src io.Reader
	r   io.Reader
	err error // a failure to read the stream as gzip; io.EOF is not one
}

func newSQLReader(src io.Reader) *sqlReader { return &sqlReader{src: src} }

func (s *sqlReader) Read(p []byte) (int, error) {
	if s.r == nil {
		br := bufio.NewReaderSize(s.src, 64*1024)
		head, _ := br.Peek(2)
		if len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
			zr, err := gzip.NewReader(br)
			if err != nil {
				s.err = err
				return 0, err
			}
			s.r = zr
		} else {
			s.r = br
		}
	}
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF && s.err == nil {
		s.err = err
	}
	return n, err
}

// Failed is the error that stopped the stream short of its end, or nil. A gzip
// stream checks its own length and CRC at the end, so a truncated or damaged
// backup is reported here rather than fed to psql as a shorter script.
func (s *sqlReader) Failed() error { return s.err }
