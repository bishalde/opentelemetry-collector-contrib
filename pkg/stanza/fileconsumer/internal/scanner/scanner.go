// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scanner // import "github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/internal/scanner"

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/stanzaerrors"
)

const DefaultBufferSize = 16 * 1024

// Scanner is a scanner that maintains position
type Scanner struct {
	pos int64
	*bufio.Scanner
	holdPartialAtEOF func() bool
}

// New creates a new positional scanner
func New(r io.Reader, maxLogSize int, buf []byte, startOffset int64, splitFunc bufio.SplitFunc, isGzip bool) *Scanner {
	s := &Scanner{Scanner: bufio.NewScanner(r), pos: startOffset}
	s.Buffer(buf, maxLogSize)
	var scanFunc bufio.SplitFunc
	if !isGzip {
		scanFunc = func(data []byte, atEOF bool) (advance int, token []byte, err error) {
			advance, token, err = splitFunc(data, atEOF)
			s.pos += int64(advance)
			return advance, token, err
		}
	} else {
		scanFunc = func(data []byte, atEOF bool) (advance int, token []byte, err error) {
			advance, token, err = splitFunc(data, atEOF)
			// flush data if there are no more tokens but there is still data left
			// this is because gzip reader reads the entire compressed stream in one go
			// unless the stream is known to be incomplete, in which case the rest of the
			// data will be read once more of the stream is available.
			if advance == 0 && token == nil && atEOF && len(data) > 0 && !s.holdPartial() {
				advance = len(data)
				token = data
			}

			s.pos += int64(advance)
			return advance, token, err
		}
	}
	s.Split(scanFunc)
	return s
}

// HoldPartialAtEOF sets a function reporting whether data left at EOF without a
// complete token should be kept for a later read instead of being flushed. It only
// affects gzip scanners, which otherwise flush remaining data at EOF.
func (s *Scanner) HoldPartialAtEOF(hold func() bool) {
	s.holdPartialAtEOF = hold
}

func (s *Scanner) holdPartial() bool {
	return s.holdPartialAtEOF != nil && s.holdPartialAtEOF()
}

// Pos returns the current position of the scanner
func (s *Scanner) Pos() int64 {
	return s.pos
}

func (s *Scanner) Error() error {
	err := s.Err()
	if errors.Is(err, bufio.ErrTooLong) {
		return stanzaerrors.NewError("log entry too large", "increase max_log_size or ensure that multiline regex patterns terminate")
	}
	if err != nil {
		return fmt.Errorf("scanner error: %w", err)
	}
	return nil
}
