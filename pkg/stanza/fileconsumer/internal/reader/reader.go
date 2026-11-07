// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reader // import "github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/internal/reader"

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.uber.org/zap"
	"golang.org/x/text/encoding"

	"github.com/open-telemetry/opentelemetry-collector-contrib/internal/coreinternal/textutils"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/emit"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/internal/fingerprint"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/internal/header"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/fileconsumer/internal/scanner"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/flush"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/stanza/tokenlen"
)

const gzipExtension = ".gz"

type Metadata struct {
	Fingerprint      *fingerprint.Fingerprint
	Offset           int64
	RecordNum        int64
	FileAttributes   map[string]any
	HeaderFinalized  bool
	FlushState       flush.State
	TokenLenState    tokenlen.State
	FileType         string
	TruncateSkipping bool

	// DecompressedBytesToSkip is the number of bytes of the decompressed gzip stream
	// starting at Offset that have already been consumed. It is set when a plaintext
	// file is compressed, and when a gzip stream is read before it is complete, so the
	// next read resumes from a valid gzip header instead of the middle of the stream.
	// It is kept in memory between polls and is not persisted in checkpoints.
	DecompressedBytesToSkip int64

	// LastObservedPath and LastObservedMtime are used by the
	// skip_unmodified_files config option to skip re-opening and
	// re-fingerprinting a file whose path+mtime is unchanged since the last
	// observation. They are populated on a best-effort basis by the manager
	// when the option is enabled and are safe to leave at their zero values
	// (the option-off code path does not read them).
	LastObservedPath  string
	LastObservedMtime time.Time
}

// Reader manages a single file
type Reader struct {
	*Metadata
	set                    component.TelemetrySettings
	fileName               string
	file                   *os.File
	reader                 io.Reader
	fingerprintSize        int
	bufPool                *sync.Pool
	initialBufferSize      int
	maxLogSize             int
	headerSplitFunc        bufio.SplitFunc
	contentSplitFunc       bufio.SplitFunc
	decoder                *encoding.Decoder
	headerReader           *header.Reader
	emitFunc               emit.Callback
	deleteAtEOF            bool
	needsUpdateFingerprint bool
	compression            string
	acquireFSLock          bool
	fileCacheAdvise        bool
	maxBatchSize           int
	// gzipStreamIncomplete is set when the gzip stream ended before its trailer,
	// meaning the file is still being written.
	gzipStreamIncomplete bool
}

// ReadToEnd will read until the end of the file
func (r *Reader) ReadToEnd(ctx context.Context) {
	if r.acquireFSLock {
		if !r.tryLockFile() {
			return
		}
		defer r.unlockFile()
	}

	// completed is false when reading was interrupted by a canceled context before the end of the file.
	completed := true
	if r.compression == "gzip" || (r.compression == "auto" && r.FileType == gzipExtension) {
		// createGzipReader resets DecompressedBytesToSkip, so capture the state before calling it.
		startOffset, startRecordNum, startSkip := r.Offset, r.RecordNum, r.DecompressedBytesToSkip
		currentEOF, err := r.createGzipReader()
		if err != nil {
			return
		}
		// Offset tracking in an uncompressed file is based on the length of emitted tokens, but in this case
		// we need to set the offset to the end of the file. A gzip stream cannot be resumed mid-stream, so
		// if reading was interrupted by shutdown, roll back to re-read the whole chunk instead of skipping it.
		defer func() {
			if !completed {
				r.Offset, r.RecordNum, r.DecompressedBytesToSkip = startOffset, startRecordNum, startSkip
				return
			}
			if r.gzipStreamIncomplete {
				// The stream is still being written, so currentEOF points into the middle of it.
				// Stay at the start of the stream and skip what was consumed on the next read.
				// Offset advanced by the decompressed length of the consumed tokens.
				r.DecompressedBytesToSkip = startSkip + (r.Offset - startOffset)
				r.Offset = startOffset
				return
			}
			r.Offset = currentEOF
		}()
	} else {
		r.reader = r.file
	}

	if r.fileCacheAdvise && r.FileType != gzipExtension {
		r.fadviseFile()
	}

	if _, err := r.file.Seek(r.Offset, 0); err != nil {
		r.set.Logger.Error("failed to seek", zap.Error(err))
		return
	}

	defer func() {
		if r.needsUpdateFingerprint {
			r.updateFingerprint()
		}
	}()

	if r.headerReader != nil {
		if r.readHeader(ctx) {
			completed = ctx.Err() == nil
			return
		}
	}

	completed = r.readContents(ctx)
}

// createGzipReader creates gzip reader and returns the file offset
func (r *Reader) createGzipReader() (int64, error) {
	// We need to create a gzip reader each time ReadToEnd is called because the underlying
	// SectionReader can only read a fixed window (from previous offset to EOF).
	info, err := r.file.Stat()
	if err != nil {
		r.set.Logger.Error("failed to stat", zap.Error(err))
		return 0, err
	}
	currentEOF := info.Size()

	// Offset is always the start of a gzip stream. When a plaintext file has been
	// compressed, Offset is 0 and the entire .gz file is a new byte stream. When a
	// stream was read before it was complete, Offset is that stream's start.
	// DecompressedBytesToSkip holds the number of already-consumed decompressed bytes to discard.
	compressedStart := r.Offset

	// use a gzip Reader with an underlying SectionReader to pick up at the last
	// offset of a gzip compressed file
	gzipReader, err := gzip.NewReader(io.NewSectionReader(r.file, compressedStart, currentEOF-compressedStart))
	if err != nil {
		if !errors.Is(err, io.EOF) {
			r.set.Logger.Error("failed to create gzip reader", zap.Error(err))
		}
		return 0, err
	}

	// Skip past already-consumed decompressed bytes so only new lines are processed.
	if r.DecompressedBytesToSkip > 0 {
		if _, err := io.CopyN(io.Discard, gzipReader, r.DecompressedBytesToSkip); err != nil {
			r.set.Logger.Error("failed to skip already-consumed decompressed bytes", zap.Error(err))
			return 0, err
		}
		r.DecompressedBytesToSkip = 0
	}
	r.gzipStreamIncomplete = false
	r.reader = &incompleteGzipReader{reader: gzipReader, incomplete: &r.gzipStreamIncomplete}
	return currentEOF, nil
}

// incompleteGzipReader reports the end of a gzip stream that is missing its trailer as
// io.EOF, so the available lines are read like a plaintext file that is still being
// written, and records that the stream is incomplete.
type incompleteGzipReader struct {
	reader     io.Reader
	incomplete *bool
}

func (g *incompleteGzipReader) Read(p []byte) (int, error) {
	n, err := g.reader.Read(p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		*g.incomplete = true
		return n, io.EOF
	}
	return n, err
}

func (r *Reader) readHeader(ctx context.Context) (doneReadingFile bool) {
	bufPtr := r.getBufPtrFromPool()
	defer r.bufPool.Put(bufPtr)
	s := scanner.New(r, r.maxLogSize, *bufPtr, r.Offset, r.headerSplitFunc, r.FileType == gzipExtension)
	s.HoldPartialAtEOF(func() bool { return r.gzipStreamIncomplete })

	// Read the tokens from the file until no more header tokens are found or the end of file is reached.
	for {
		select {
		case <-ctx.Done():
			return true
		default:
		}

		ok := s.Scan()
		if !ok {
			if err := s.Error(); err != nil {
				r.set.Logger.Error("failed during header scan", zap.Error(err))
			} else {
				r.set.Logger.Debug("end of file reached", zap.Bool("delete_at_eof", r.deleteAtEOF))
				if r.deleteAtEOF {
					r.delete()
				}
			}
			// Either end of file was reached, or file cannot be scanned.
			return true
		}

		token, err := textutils.DecodeAsString(r.decoder, s.Bytes())
		if err != nil {
			r.set.Logger.Error("failed to decode header token", zap.Error(err))
			r.Offset = s.Pos() // move past the bad token or we may be stuck
			continue
		}

		err = r.headerReader.Process(ctx, token, r.FileAttributes)
		if err != nil {
			if errors.Is(err, header.ErrEndOfHeader) {
				// End of header reached.
				break
			}
			r.set.Logger.Error("failed to process header token", zap.Error(err))
		}

		r.Offset = s.Pos()
	}

	// Clean up the header machinery
	if err := r.headerReader.Stop(); err != nil {
		r.set.Logger.Error("failed to stop header pipeline during finalization", zap.Error(err))
	}
	r.headerReader = nil
	r.HeaderFinalized = true

	// Reset position in file to r.Offset after the header scanner might have moved it past a content token.
	if _, err := r.file.Seek(r.Offset, 0); err != nil {
		r.set.Logger.Error("failed to seek post-header", zap.Error(err))
		return true
	}

	return false
}

// readContents reads and emits tokens until the end of the file. It returns false if reading was
// interrupted because the context was canceled, either before the end of the file or during an emit.
func (r *Reader) readContents(ctx context.Context) (completed bool) {
	var buf []byte
	if r.TokenLenState.MinimumLength <= r.initialBufferSize {
		bufPtr := r.getBufPtrFromPool()
		buf = *bufPtr
		defer r.bufPool.Put(bufPtr)
	} else {
		// If we previously saw a potential token larger than the default buffer,
		// size the buffer to be at least one byte larger so we can see if there's more data.
		// Usually, expect this to be a rare event so that we don't bother pooling this special buffer size.
		buf = make([]byte, 0, r.TokenLenState.MinimumLength+1)
	}
	s := scanner.New(r, r.maxLogSize, buf, r.Offset, r.contentSplitFunc, r.FileType == gzipExtension)
	s.HoldPartialAtEOF(func() bool { return r.gzipStreamIncomplete })

	tokenBodies := make([][]byte, r.maxBatchSize)
	tokenOffsets := make([]int64, r.maxBatchSize+1)

	numTokensBatched := 0
	tokenOffsets[0] = r.Offset
	// Iterate over the contents of the file.
	for {
		select {
		case <-ctx.Done():
			return false
		default:
		}

		ok := s.Scan()
		if !ok {
			scanErr := s.Error()
			if scanErr != nil {
				r.set.Logger.Error("failed during scan", zap.Error(scanErr))
			}

			if numTokensBatched > 0 {
				if !r.emitBatch(ctx, tokenBodies[:numTokensBatched], tokenOffsets) {
					return false
				}
				r.RecordNum += int64(numTokensBatched)
				r.Offset = s.Pos()
			}

			if scanErr == nil && r.deleteAtEOF {
				r.delete()
			}

			return true
		}

		var err error
		tokenBodies[numTokensBatched], err = r.decoder.Bytes(s.Bytes())
		tokenOffsets[numTokensBatched+1] = s.Pos()
		if err != nil {
			r.set.Logger.Error("failed to decode token", zap.Error(err))
			r.Offset = s.Pos() // move past the bad token or we may be stuck
			continue
		}
		numTokensBatched++

		if r.maxBatchSize > 0 && numTokensBatched >= r.maxBatchSize {
			if !r.emitBatch(ctx, tokenBodies[:numTokensBatched], tokenOffsets) {
				return false
			}
			// We can only advance the offset and record number if the batch was successfully emitted.
			// If the context was cancelled during the emit, the batch may not have been consumed, so we don't want to checkpoint it.
			r.RecordNum += int64(numTokensBatched)
			numTokensBatched = 0
			r.Offset, tokenOffsets[0] = s.Pos(), s.Pos()
		}
	}
}

// emitBatch emits the batched tokens and reports whether the offset and record number may be
// advanced past them. If the context was cancelled during the emit, the batch may not have been
// consumed, so false is returned to keep the batch from being checkpointed.
func (r *Reader) emitBatch(ctx context.Context, tokens [][]byte, offsets []int64) bool {
	if err := r.emitFunc(ctx, tokens, r.FileAttributes, r.RecordNum+int64(len(tokens)), offsets); err != nil {
		r.set.Logger.Error("failed to emit token", zap.Error(err))
	}
	return ctx.Err() == nil
}

// Delete will close and delete the file
func (r *Reader) delete() {
	r.close()
	if err := os.Remove(r.fileName); err != nil {
		r.set.Logger.Error("could not delete", zap.String("filename", r.fileName))
	}
}

// Close will close the file and return the metadata
func (r *Reader) Close() *Metadata {
	r.close()
	m := r.Metadata
	r.Metadata = nil
	return m
}

func (r *Reader) close() {
	if r.file != nil {
		if err := r.file.Close(); err != nil {
			r.set.Logger.Debug("Problem closing reader", zap.Error(err))
		}
		r.file = nil
	}

	if r.headerReader != nil {
		if err := r.headerReader.Stop(); err != nil {
			r.set.Logger.Error("Failed to stop header pipeline", zap.Error(err))
		}
	}
}

// Read from the file and update the fingerprint if necessary
func (r *Reader) Read(dst []byte) (n int, err error) {
	n, err = r.reader.Read(dst)
	if n == 0 || err != nil {
		return n, err
	}

	if !r.needsUpdateFingerprint && r.Fingerprint.Len() < r.fingerprintSize {
		r.needsUpdateFingerprint = true
	}
	return n, err
}

func (r *Reader) NameEquals(other *Reader) bool {
	return r.fileName == other.fileName
}

// Validate returns true if the reader still has a valid file handle, false otherwise.
func (r *Reader) Validate() bool {
	if r.file == nil {
		return false
	}
	refreshedFingerprint, err := fingerprint.NewFromFile(r.file, r.fingerprintSize, r.compression != "", r.set.Logger)
	if err != nil {
		return false
	}
	return refreshedFingerprint.StartsWith(r.Fingerprint)
}

func (r *Reader) GetFileName() string {
	return r.fileName
}

func (m Metadata) GetFingerprint() *fingerprint.Fingerprint {
	return m.Fingerprint
}

func (r *Reader) updateFingerprint() {
	r.needsUpdateFingerprint = false
	if r.file == nil {
		return
	}
	refreshedFingerprint, err := fingerprint.NewFromFile(r.file, r.fingerprintSize, r.compression != "", r.set.Logger)
	if err != nil {
		return
	}
	if r.Fingerprint.Len() > 0 && !refreshedFingerprint.StartsWith(r.Fingerprint) {
		return // fingerprint tampered, likely due to truncation
	}
	r.Fingerprint = refreshedFingerprint
}

func (r *Reader) getBufPtrFromPool() *[]byte {
	bufP := r.bufPool.Get()
	if bufP == nil {
		buf := make([]byte, 0, r.initialBufferSize)
		return &buf
	}
	return bufP.(*[]byte)
}
