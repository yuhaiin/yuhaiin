package disk

import (
	"bufio"
	"errors"
	"io"
	"math"
	"os"
)

const streamChunkSize = 32 << 10

// spool is an append-only temporary file. A nil spool is valid and empty.
type spool struct {
	file *os.File
	size int64
}

func newSpool(dir string) (*spool, error) {
	file, err := os.CreateTemp(dir, "spool-*.tmp")
	if err != nil {
		return nil, err
	}
	return &spool{file: file}, nil
}

func (s *spool) Write(data []byte) (int, error) {
	n, err := s.file.Write(data)
	s.size += int64(n)
	return n, err
}

func (s *spool) writeRun(fill func(*bufio.Writer) error) (run, error) {
	start := s.size
	w := bufio.NewWriterSize(s, runBufferSize)
	if err := fill(w); err != nil {
		return run{}, err
	}
	err := w.Flush()
	return run{off: start, size: s.size - start}, err
}

func (s *spool) close() error {
	if s == nil {
		return nil
	}
	// Windows can only remove the file once it is closed.
	return errors.Join(s.file.Close(), os.Remove(s.file.Name()))
}

// stream collects one section of an index file. Several streams grow side by
// side in one spool: each keeps only its last partial chunk in memory.
type stream struct {
	chunks []int64
	tail   []byte
}

func (s *stream) size() int64 {
	return int64(len(s.chunks))*streamChunkSize + int64(len(s.tail))
}

func (s *stream) write(spool *spool, data []byte) error {
	for {
		n := min(len(data), streamChunkSize-len(s.tail))
		s.tail = append(s.tail, data[:n]...)
		data = data[n:]
		if len(s.tail) == streamChunkSize {
			s.chunks = append(s.chunks, spool.size)
			if _, err := spool.Write(s.tail); err != nil {
				return err
			}
			s.tail = s.tail[:0]
		}
		if len(data) == 0 {
			return nil
		}
	}
}

func (s *stream) copyTo(w io.Writer, spool *spool, buf []byte) error {
	for _, off := range s.chunks {
		if _, err := spool.file.ReadAt(buf[:streamChunkSize], off); err != nil {
			return err
		}
		if _, err := w.Write(buf[:streamChunkSize]); err != nil {
			return err
		}
	}
	_, err := w.Write(s.tail)
	return err
}

// mapSections writes the streams back to back into a new file, maps it, and
// returns the whole mapping together with one view per stream.
func mapSections(path string, spool *spool, streams ...*stream) (data []byte, sections [][]byte, err error) {
	var size int64
	for _, s := range streams {
		size += s.size()
	}
	if size > math.MaxInt {
		return nil, nil, errors.New("disk trie index exceeds the address space")
	}
	if size != 0 {
		if err := writeSections(path, spool, streams); err != nil {
			return nil, nil, err
		}
		if data, err = mapFile(path, int(size)); err != nil {
			return nil, nil, err
		}
	}

	rest := data
	for _, s := range streams {
		sections = append(sections, rest[:s.size()])
		rest = rest[s.size():]
	}
	return data, sections, nil
}

func writeSections(path string, spool *spool, streams []*stream) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := copySections(file, spool, streams); err != nil {
		return errors.Join(err, file.Close(), os.Remove(path))
	}
	return file.Close()
}

func copySections(file *os.File, spool *spool, streams []*stream) error {
	w := bufio.NewWriterSize(file, 2*streamChunkSize)
	buf := make([]byte, streamChunkSize)
	for _, s := range streams {
		if err := s.copyTo(w, spool, buf); err != nil {
			return err
		}
	}
	return w.Flush()
}
