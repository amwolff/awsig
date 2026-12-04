package awsig

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	headerContentLength            = "content-length"
	headerHost                     = "host"
	headerTransferEncoding         = "transfer-encoding"
	headerXAmzDecodedContentLength = xAmzHeaderPrefix + "decoded-content-length"

	v4AuthorizationHeaderCredentialPrefix     = "Credential="
	v4AuthorizationHeaderSignedHeadersPrefix  = "SignedHeaders="
	v4AuthorizationHeaderSignaturePrefix      = "Signature="
	v4AuthorizationHeaderCredentialTerminator = "aws4_request"

	unsignedPayload                            = "UNSIGNED-PAYLOAD"
	streamingUnsignedPayloadTrailer            = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	streamingAWS4HMACSHA256Payload             = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	streamingAWS4HMACSHA256PayloadTrailer      = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	streamingAWS4ECDSAP256SHA256Payload        = "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"
	streamingAWS4ECDSAP256SHA256PayloadTrailer = "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER"

	queryXAmzAlgorithm     = "X-Amz-Algorithm"
	queryXAmzCredential    = "X-Amz-Credential"
	queryXAmzDate          = "X-Amz-Date"
	queryXAmzExpires       = "X-Amz-Expires"
	queryXAmzSecurityToken = "X-Amz-Security-Token"
	queryXAmzSignedHeaders = "X-Amz-SignedHeaders"
	queryXAmzSignature     = "X-Amz-Signature"

	chunkMaxLengthEncoded        = "140000000"
	chunkMaxLength               = 5368709120 // 5 GiB
	chunkMinLength               = 8192       // 8 KiB
	chunkSignaturePrefix         = "chunk-signature="
	chunkTrailingHeaderPrefix    = "x-amz-checksum-"
	chunkTrailingSignatureHeader = "x-amz-trailer-signature"

	// chunkTrailingWhitespaceMaxLength is the maximum number of whitespace bytes we allow in a
	// trailing header line. It accommodates one byte of whitespace on each side of the header key
	// and one on each side of the header value. This is sufficient for the "value\n\r\n" line
	// ending that S3 supports.
	// https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html#trailing-checksums-trailer-chunk-format
	//
	// Note that S3 accepts any amount of whitespace.
	chunkTrailingWhitespaceMaxLength = 4

	// chunkTrailingSignatureLineMaxLength is the maximum length of the trailer signature line,
	// including its colon, allowed whitespace, and terminator (CRLF).
	chunkTrailingSignatureLineMaxLength = len(chunkTrailingSignatureHeader) + 1 +
		signatureV4EncodedLength + chunkTrailingWhitespaceMaxLength + len(crlf)

	cr   = '\r'
	lf   = '\n'
	crlf = "\r\n"
)

type v4Reader struct {
	r  io.Reader
	ir *integrityReader

	unsigned        bool
	multipleChunks  bool
	trailingHeader  bool
	trailingSumAlgo ChecksumAlgorithm

	signingAlgo     v4SigningAlgorithm
	dateTime        string
	scope           scope
	secretAccessKey string

	integrity            expectedIntegrity
	decodedContentLength int64

	chunkCount             int
	chunkLength            int64
	chunkBytesLeft         int64
	chunkSHA256            hash.Hash
	chunkPreviousSignature signatureV4
	chunkExpectedSignature signatureV4

	scratch []byte
}

func (r *v4Reader) reuseBuffer(buf []byte, size int) []byte {
	if cap(r.scratch) < size {
		if len(buf) >= size {
			return buf[:size]
		}
		r.scratch = make([]byte, size)
	}
	return r.scratch[:size]
}

// S3 reports these as an incomplete body.
var (
	// errMalformedChunk is a malformed aws-chunked size line or line ending.
	errMalformedChunk = nestError(io.ErrUnexpectedEOF, "the chunk is malformed")
	// errDecodedLengthMismatch is aws-chunked data of another length than the declared decoded
	// length.
	errDecodedLengthMismatch = nestError(io.ErrUnexpectedEOF, "the chunks do not add up to the decoded content length")
)

func (r *v4Reader) consumeLF(buf []byte) error {
	buf = r.reuseBuffer(buf, 1)

	if _, err := io.ReadFull(r.r, buf); err != nil {
		return err
	}

	if buf[0] != lf {
		return errMalformedChunk
	}

	return nil
}

func (r *v4Reader) consumeCRLF(buf []byte) error {
	buf = r.reuseBuffer(buf, 2)

	if _, err := io.ReadFull(r.r, buf); err != nil {
		return err
	}

	if buf[0] != cr || buf[1] != lf {
		return errMalformedChunk
	}

	return nil
}

func (r *v4Reader) readChunkLength(buf []byte) (int64, error) {
	var (
		rawLength      []byte
		separatorFound bool
	)

	buf = r.reuseBuffer(buf, 1)

Loop:
	for i := 0; i < len(chunkMaxLengthEncoded) && !separatorFound; i++ {
		if _, err := io.ReadFull(r.r, buf); err != nil {
			return 0, err
		}

		switch buf[0] {
		case cr:
			if !r.unsigned {
				return 0, errMalformedChunk
			}

			if err := r.consumeLF(buf); err != nil {
				return 0, err
			}

			separatorFound = true
			break Loop
		case ';':
			if r.unsigned {
				return 0, errMalformedChunk
			}

			separatorFound = true
			break Loop
		default:
			rawLength = append(rawLength, buf[0])
		}
	}

	if !separatorFound {
		return 0, errMalformedChunk
	}

	length, err := strconv.ParseInt(string(rawLength), 16, 64)
	if err != nil || length < 0 {
		return 0, errMalformedChunk
	}

	return length, nil
}

func (r *v4Reader) readChunkSignature(prefix string, buf []byte) (signatureV4, error) {
	buf = r.reuseBuffer(buf, len(prefix)+signatureV4EncodedLength)

	if _, err := io.ReadFull(r.r, buf); err != nil {
		return nil, err
	}

	rawSignature := bytes.TrimPrefix(buf, []byte(prefix))

	signature, err := newSignatureV4FromEncoded(rawSignature)
	if err != nil {
		return nil, ErrInvalidSignature
	}

	// S3 reads the signature up to the CRLF, so other bytes make it a signature that doesn't match.
	if err := r.consumeCRLF(buf); errors.Is(err, errMalformedChunk) {
		return nil, ErrSignatureDoesNotMatch
	} else if err != nil {
		return nil, err
	}

	return signature, nil
}

func (r *v4Reader) readChunkMeta(buf []byte) (int64, signatureV4, error) {
	length, err := r.readChunkLength(buf)
	if err != nil {
		return 0, nil, err
	}

	var signature signatureV4

	if !r.unsigned {
		signature, err = r.readChunkSignature(chunkSignaturePrefix, buf)
		if err != nil {
			return 0, nil, err
		}
	}

	return length, signature, nil
}

func (r *v4Reader) currentChunkSignatureData() signatureV4Data {
	return signatureV4Data{
		algorithm:       r.signingAlgo,
		algorithmSuffix: algorithmSuffixPayload,
		dateTime:        r.dateTime,
		scope:           r.scope,
		previous:        r.chunkPreviousSignature,
		digest:          r.chunkSHA256.Sum(nil),
	}
}

// cutChunkTrailerLine splits the first CRLF-terminated line from data, returning
// the line without its terminator and the remaining bytes.
//
// If data exceeds maxLength (which includes the CRLF) without a CRLF, or if the
// line is not properly terminated by CRLF, an error is returned.
func cutChunkTrailerLine(data []byte, maxLength int) (line, rest []byte, err error) {
	window := data[:min(len(data), maxLength)]

	i := bytes.Index(window, []byte(crlf))
	if i < 0 {
		if len(window) == maxLength {
			return nil, nil, nestError(ErrMalformedTrailer, "trailing header line is too long")
		}
		return nil, nil, nestError(io.ErrUnexpectedEOF, "trailing header line is not terminated by CRLF")
	}

	return data[:i], data[i+len(crlf):], nil
}

// parseChunkTrailerHeader splits a trailing header line into its name and value.
// It trims surrounding whitespace from both parts. If the line does not contain
// a colon, an error is returned.
func parseChunkTrailerHeader(line []byte) (name, value []byte, err error) {
	before, after, ok := bytes.Cut(line, []byte{':'})
	if !ok {
		return nil, nil, nestError(ErrMalformedTrailer, "trailing header line has no colon")
	}
	return bytes.TrimSpace(before), bytes.TrimSpace(after), nil
}

// readChunkTrailer reads and validates the trailer chunk contained within the provided buffer.
//
// The chunk must consist of the following parts in order:
//   - Exactly one trailing header, which is the checksum header corresponding to the algorithm
//     of the trailing checksum request.
//   - The trailer signature for signed payloads.
//   - The CRLF terminating the chunk, which follows the trailer signature line for signed payloads
//     and the trailing header line for unsigned payloads. Anything after it is ignored.
//
// We intentionally diverge from S3 in the following ways in order to impose a strict bound on the
// amount of data read and to avoid unnecessary work:
//   - S3 accepts any number of trailing headers before the signature line, signs them in sorted
//     order, and verifies the signature before rejecting undeclared trailing headers. We only
//     support a single trailing header, and we return ErrMalformedTrailer as soon as a second
//     header line that isn't the trailer signature appears. As a result, a bad signature accompanied
//     by an extra header is reported as ErrMalformedTrailer instead of ErrSignatureDoesNotMatch.
//   - For a trailing header line that is too long to be valid, we return ErrMalformedTrailer
//     immediately instead of ErrSignatureDoesNotMatch.
//   - S3 verifies the signature before it validates the trailing headers' names and values. We
//     validate the trailing header first, so that we don't compute a signature for a trailer that
//     we're going to reject anyway. As a result, a bad signature accompanied by an undeclared
//     header or an invalid value is reported as ErrMalformedTrailer or ErrInvalidTrailingChecksum
//     instead of ErrSignatureDoesNotMatch.
//   - S3 trims any amount of whitespace (including a LF, CR, or tab, and excluding the protocol-
//     significant sequence CRLF) from around a trailing header's key and value. We, however, accept
//     at most chunkTrailingWhitespaceMaxLength bytes of whitespace per line to strictly limit the
//     amount of bytes we read.
//
// Like S3, we ignore any bytes following the CRLF that terminates the chunk. (For requests without
// a trailer, which are not handled here, such bytes are rejected.)
func (r *v4Reader) readChunkTrailer(buf []byte) error {
	expectedName := chunkTrailingHeaderPrefix + r.trailingSumAlgo.String()

	// The maximum length of a trailing header line includes the header name, colon, header value,
	// allowed whitespace, and CRLF.
	headerLineMaxLength := len(expectedName) + 1 + r.trailingSumAlgo.base64Length() +
		chunkTrailingWhitespaceMaxLength + len(crlf)
	trailerMaxLength := headerLineMaxLength + len(crlf)
	if !r.unsigned {
		trailerMaxLength += chunkTrailingSignatureLineMaxLength
	}

	buf = r.reuseBuffer(buf, trailerMaxLength)

	// Read up to the maximum possible length of a valid trailer here because the trailer chunk's
	// length isn't known upfront. This is safe because any data after the trailer's CRLF is ignored.
	//
	// Valid trailers are usually shorter than our buffer, and this causes io.ReadFull to return
	// io.ErrUnexpectedEOF after a partial read. Therefore, don't treat io.ErrUnexpectedEOF as
	// a failure; allow the parsing logic below to determine whether the bytes we read form a
	// valid trailer.
	n, err := io.ReadFull(r.r, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		if errors.Is(err, io.EOF) {
			return nestError(io.ErrUnexpectedEOF, "trailer is missing")
		}
		return err
	}
	buf = buf[:n]

	// Account for the possibility of a signed trailer omitting its trailing header.
	// In such a case, the first line is the signature line.
	firstLineMaxLength := headerLineMaxLength
	if !r.unsigned {
		firstLineMaxLength = max(firstLineMaxLength, chunkTrailingSignatureLineMaxLength)
	}

	line, buf, err := cutChunkTrailerLine(buf, firstLineMaxLength)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(line)) == 0 {
		if r.unsigned {
			return nestError(io.ErrUnexpectedEOF, "trailer ended before the trailing header")
		}
		return nestError(io.ErrUnexpectedEOF, "trailer ended before the trailer signature")
	}

	name, value, err := parseChunkTrailerHeader(line)
	if err != nil {
		return err
	}
	if !r.unsigned && strings.EqualFold(string(name), chunkTrailingSignatureHeader) {
		return nestError(io.ErrUnexpectedEOF, "trailer signature was not preceded by a trailing header")
	}

	if len(line)+len(crlf) > headerLineMaxLength {
		return nestError(ErrMalformedTrailer, "trailing header line is too long")
	}
	if !strings.EqualFold(string(name), expectedName) {
		return nestError(ErrMalformedTrailer, "expected trailing header %q", expectedName)
	}
	if err = r.integrity.setEncoded(r.trailingSumAlgo, value); err != nil {
		return nestError(ErrInvalidRequest, "%w", nestError(ErrInvalidTrailingChecksum, "%w", err))
	}

	if r.unsigned {
		if len(buf) < len(crlf) {
			return nestError(io.ErrUnexpectedEOF, "trailer is not terminated")
		}
		if !bytes.HasPrefix(buf, []byte(crlf)) {
			return nestError(io.ErrUnexpectedEOF, "unexpected data after trailing header")
		}
		return nil
	}

	canonical := newHashBuilder(sha256.New)
	canonical.WriteString(expectedName)
	canonical.WriteByte(':')
	canonical.Write(value)
	canonical.WriteByte(lf)

	line, buf, err = cutChunkTrailerLine(buf, chunkTrailingSignatureLineMaxLength)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return nestError(io.ErrUnexpectedEOF, "trailer ended before the trailer signature")
	}

	name, value, err = parseChunkTrailerHeader(line)
	if err != nil {
		return err
	}
	if !strings.EqualFold(string(name), chunkTrailingSignatureHeader) {
		return nestError(ErrMalformedTrailer, "multiple trailing headers are not supported")
	}

	expected, err := newSignatureV4FromEncoded(value)
	if err != nil {
		return err
	}

	signature := calculateSignatureV4(signatureV4Data{
		algorithm:       r.signingAlgo,
		algorithmSuffix: algorithmSuffixTrailer,
		dateTime:        r.dateTime,
		scope:           r.scope,
		previous:        r.chunkPreviousSignature,
		digest:          canonical.Sum(),
	}, r.secretAccessKey)
	if !expected.compare(signature) {
		return ErrSignatureDoesNotMatch
	}

	if !bytes.HasPrefix(buf, []byte(crlf)) {
		return nestError(io.ErrUnexpectedEOF, "trailer is not terminated by CRLF")
	}

	return nil
}

func (r *v4Reader) close(buf []byte) error {
	if r.decodedContentLength != 0 {
		return errDecodedLengthMismatch
	}

	if !r.unsigned {
		signature := calculateSignatureV4(r.currentChunkSignatureData(), r.secretAccessKey)
		if !r.chunkExpectedSignature.compare(signature) {
			return ErrSignatureDoesNotMatch
		}
		r.chunkPreviousSignature = signature
	}

	if r.trailingHeader {
		if err := r.readChunkTrailer(buf); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	} else {
		// The final chunk's empty data is terminated by CRLF like any other chunk's.
		if err := r.consumeCRLF(buf); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		switch _, err := io.ReadFull(r.r, r.reuseBuffer(buf, 1)); { // TODO(amwolff): latch the error?
		case err == nil:
			return nestError(io.ErrUnexpectedEOF, "unexpected data after the final chunk")
		case !errors.Is(err, io.EOF):
			return err
		}
	}

	if err := r.ir.verify(r.integrity); err != nil {
		return nestError(ErrBadDigest, "verify failed: %w", err)
	}

	return io.EOF
}

func (r *v4Reader) Read(p []byte) (n int, err error) {
	if !r.multipleChunks { // fast path for single chunk
		if n, err = r.ir.Read(p); errors.Is(err, io.EOF) {
			if err := r.ir.verify(r.integrity); err != nil {
				return n, nestError(ErrBadDigest, "verify failed: %w", err)
			}
		}
		return n, err
	}

	if r.chunkBytesLeft == 0 {
		if r.chunkCount > 0 {
			if err = r.consumeCRLF(p); err != nil {
				if errors.Is(err, io.EOF) {
					return n, io.ErrUnexpectedEOF
				}
				return n, err
			}
		}

		length, signature, err := r.readChunkMeta(p)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, io.ErrUnexpectedEOF
			}
			return n, err
		}

		r.chunkBytesLeft = length

		if !r.unsigned {
			r.chunkSHA256.Reset()
			r.chunkExpectedSignature = signature
		}

		if length == 0 { // completion chunk
			return n, r.close(p)
		}
		if length > chunkMaxLength {
			return 0, ErrEntityTooLarge
		}
		// Like S3, a small chunk is refused once another chunk follows it rather than by the
		// decoded length, which might be wrong.
		if r.chunkCount > 0 && r.chunkLength < chunkMinLength {
			return 0, ErrInvalidChunkSize
		}
		r.chunkLength = length
	}

	if int64(len(p)) > r.chunkBytesLeft {
		p = p[:r.chunkBytesLeft]
	}

	n, err = r.ir.Read(p)

	if r.chunkBytesLeft -= int64(n); r.chunkBytesLeft == 0 {
		r.chunkCount++
		if !r.unsigned {
			signature := calculateSignatureV4(r.currentChunkSignatureData(), r.secretAccessKey)
			if !r.chunkExpectedSignature.compare(signature) {
				return n, ErrSignatureDoesNotMatch
			}
			r.chunkPreviousSignature = signature
		}
	}

	if r.decodedContentLength -= int64(n); r.decodedContentLength < 0 {
		return n, errDecodedLengthMismatch
	}

	if errors.Is(err, io.EOF) {
		return n, io.ErrUnexpectedEOF
	}

	return n, err
}

func (r *v4Reader) Checksums() (map[ChecksumAlgorithm][]byte, error) {
	return r.ir.checksums()
}

type invalidContentSHA256Reader struct{}

func (r invalidContentSHA256Reader) Read(_ []byte) (n int, err error) {
	return 0, ErrInvalidPresignedXAmzContentSHA256
}

func (r invalidContentSHA256Reader) Checksums() (map[ChecksumAlgorithm][]byte, error) {
	return nil, ErrInvalidPresignedXAmzContentSHA256
}

type v4VerifiedData[T any] struct {
	dateTime        string
	credential      parsedCredential
	options         parsedXAmzContentSHA256
	secretAccessKey string
	authData        T
	seedSignature   signatureV4
}

// V4VerifiedRequest implements VerifiedRequest for AWS Signature
// Version 4.
type V4VerifiedRequest[T any] struct {
	form   PostForm
	data   v4VerifiedData[T]
	source io.Reader

	wrapped *v4Reader

	algorithms      []ChecksumAlgorithm
	trailingSumAlgo *ChecksumAlgorithm
	integrity       expectedIntegrity
}

func newV4VerifiedRequestWithForm[T any](source io.Reader, data v4VerifiedData[T], form PostForm) (*V4VerifiedRequest[T], error) {
	vr := &V4VerifiedRequest[T]{
		form:      form,
		data:      data,
		source:    source,
		integrity: make(expectedIntegrity),
	}

	if data.options.sumRequest.valid() {
		return vr, vr.requestChecksum(data.options.sumRequest)
	}

	return vr, nil
}

func newV4VerifiedRequest[T any](source io.Reader, data v4VerifiedData[T]) (*V4VerifiedRequest[T], error) {
	return newV4VerifiedRequestWithForm(source, data, nil)
}

// AuthData implements VerifiedRequest.
func (vr *V4VerifiedRequest[T]) AuthData() T {
	return vr.data.authData
}

// PostForm implements VerifiedRequest.
func (vr *V4VerifiedRequest[T]) PostForm() PostForm {
	return vr.form
}

func (vr *V4VerifiedRequest[T]) addAlgorithm(algorithm ChecksumAlgorithm) error {
	if slices.Contains(vr.algorithms, algorithm) {
		return errors.New("algorithm already added")
	}
	vr.algorithms = append(vr.algorithms, algorithm)
	return nil
}

func (vr *V4VerifiedRequest[T]) requestChecksum(req ChecksumRequest) error {
	if !req.valid() {
		return fmt.Errorf("uninitialized request")
	}
	switch req.trailing {
	case true:
		if !vr.data.options.trailer {
			return nestError(ErrInvalidRequest, "%w", nestError(ErrNoTrailer, "could not set %s as trailing", req.algorithm))
		}
		if vr.trailingSumAlgo != nil {
			return fmt.Errorf("could not set %s as trailing: already set to %s", req.algorithm, *vr.trailingSumAlgo)
		}
		vr.trailingSumAlgo = &req.algorithm
		fallthrough
	default:
		if err := vr.addAlgorithm(req.algorithm); err != nil {
			return fmt.Errorf("could not add %s: %w", req.algorithm, err)
		}
		if !req.trailing {
			vr.integrity.setDecoded(req.algorithm, req.value)
		}
	}
	return nil
}

func (vr *V4VerifiedRequest[T]) requestChecksums(reqs []ChecksumRequest) error {
	for i, req := range reqs {
		if err := vr.requestChecksum(req); err != nil {
			return fmt.Errorf("could not process request %d: %w", i, err)
		}
	}
	return nil
}

// Reader implements VerifiedRequest.
func (vr *V4VerifiedRequest[T]) Reader(reqs ...ChecksumRequest) (Reader, error) {
	if vr.wrapped != nil {
		if len(reqs) > 0 {
			return nil, errors.New("cannot request additional checksums after Reader has been requested")
		}
		return vr.wrapped, nil
	}

	if err := vr.requestChecksums(reqs); err != nil {
		return nil, err
	}
	if vr.data.options.trailer && vr.trailingSumAlgo == nil {
		return nil, errors.New("the trailing checksum algorithm must be specified when the request contains a trailing header")
	}

	if vr.data.options.invalid {
		return invalidContentSHA256Reader{}, nil
	}

	var (
		ir          *integrityReader
		chunkSHA256 hash.Hash
	)

	if !vr.data.options.unsigned && vr.data.options.streaming {
		chunkSHA256 = sha256.New()
		ir = newIntegrityReader(io.TeeReader(vr.source, chunkSHA256), vr.algorithms)
	} else {
		ir = newIntegrityReader(vr.source, vr.algorithms)
	}

	vr.wrapped = &v4Reader{
		r:                      vr.source,
		ir:                     ir,
		unsigned:               vr.data.options.unsigned,
		multipleChunks:         vr.data.options.streaming,
		trailingHeader:         vr.data.options.trailer,
		signingAlgo:            vr.data.options.signingAlgo,
		dateTime:               vr.data.dateTime,
		scope:                  vr.data.credential.scope,
		secretAccessKey:        vr.data.secretAccessKey,
		integrity:              vr.integrity,
		decodedContentLength:   vr.data.options.decodedContentLength,
		chunkSHA256:            chunkSHA256,
		chunkPreviousSignature: vr.data.seedSignature,
	}

	if vr.trailingSumAlgo != nil {
		vr.wrapped.trailingSumAlgo = *vr.trailingSumAlgo
	}

	return vr.wrapped, nil
}

// V4 implements AWS Signature Version 4 verification.
type V4[T any] struct {
	provider CredentialsProvider[T]
	config   V4Config

	now func() time.Time
}

// V4Config contains configuration for V4.
type V4Config struct {
	Region                 string
	Service                string
	SkipRegionVerification bool
}

// NewV4 creates a new V4 with the given provider and config.
func NewV4[T any](provider CredentialsProvider[T], config V4Config) *V4[T] {
	return &V4[T]{
		provider: provider,
		config:   config,
		now:      time.Now,
	}
}

func (v4 *V4[T]) parseTime(headers http.Header) (string, time.Time, error) {
	if v := headers.Values(headerXAmzDate); len(v) > 0 {
		if v[0] == "" {
			return "", time.Time{}, ErrInvalidDateHeader
		}

		main := v[0]

		parsed, err := parseTimeWithFormats(main, []string{timeFormatISO8601})
		if err != nil {
			return "", time.Time{}, nestError(
				ErrInvalidDateHeader,
				"parsing time with formats failed: %w", err,
			)
		}
		return main, parsed, nil
	}
	if v := headers.Values(headerDate); len(v) > 0 {
		if v[0] == "" {
			return "", time.Time{}, ErrInvalidDateHeader // no date header at all
		}

		parsed, err := parseTimeWithFormats(v[0], httpTimeFormats)
		if err != nil {
			return "", time.Time{}, nestError(
				ErrInvalidDateHeader,
				"parsing time with formats failed: %w", err,
			)
		}
		return parsed.Format(timeFormatISO8601), parsed, nil
	}
	return "", time.Time{}, ErrInvalidDateHeader // no date header at all
}

func (v4 *V4[T]) parseSigningAlgo(rawAlgorithm string) (v4SigningAlgorithm, error) {
	if !strings.HasPrefix(rawAlgorithm, v4SigningAlgorithmPrefix) {
		return 0, nestError(
			ErrUnsupportedSignature,
			"the Algorithm parameter does not contain a valid signing algorithm",
		)
	}

	switch rawAlgorithm[len(v4SigningAlgorithmPrefix):] {
	case algorithmHMACSHA256.String():
		return algorithmHMACSHA256, nil
	case algorithmECDSAP256SHA256.String():
		return 0, nestError(
			ErrNotImplemented,
			"calculation using the AWS4-ECDSA-P256-SHA256 algorithm is not implemented yet",
		)
	default:
		return 0, nestError(
			ErrUnsupportedSignature,
			"the Algorithm parameter does not contain a valid signing algorithm",
		)
	}
}

type parsedCredential struct {
	accessKeyID string
	scope       scope
}

func (v4 *V4[T]) parseCredential(rawCredential string, expectedDate time.Time, skipPrefixCheck bool, malformed error) (parsedCredential, error) {
	if !skipPrefixCheck {
		if !strings.HasPrefix(rawCredential, v4AuthorizationHeaderCredentialPrefix) {
			return parsedCredential{}, nestError(
				malformed,
				"the Credential parameter is missing",
			)
		}
		rawCredential = rawCredential[len(v4AuthorizationHeaderCredentialPrefix):]
	}

	parts := strings.SplitN(rawCredential, "/", 5)

	if len(parts) != 5 {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain necessary parts",
		)
	}

	// TODO(amwolff): optional Access Key ID validation

	date, err := time.Parse(timeFormatYYYYMMDD, parts[1])
	if err != nil {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain a valid date: %w", err,
		)
	}

	if date.Year() != expectedDate.Year() || date.Month() != expectedDate.Month() || date.Day() != expectedDate.Day() {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain the expected date",
		)
	}

	if !v4.config.SkipRegionVerification && parts[2] != v4.config.Region {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain the expected region",
		)
	}

	if parts[3] != v4.config.Service {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain the expected service",
		)
	}

	if parts[4] != v4AuthorizationHeaderCredentialTerminator {
		return parsedCredential{}, nestError(
			malformed,
			"the Credential parameter does not contain the expected terminator",
		)
	}

	return parsedCredential{
		accessKeyID: parts[0],
		scope: scope{
			date:    parts[1],
			region:  parts[2],
			service: parts[3],
		},
	}, nil
}

// headerValues returns the values of the named header. Go's HTTP server moves Transfer-Encoding from
// r.Header to r.TransferEncoding, but clients sign it, such as the AWS CLI v1 sending an aws-chunked
// body with a trailer.
func headerValues(r *http.Request, name string) []string {
	if name == headerTransferEncoding {
		return r.TransferEncoding
	}
	return r.Header.Values(name)
}

func (v4 *V4[T]) parseSignedHeaders(rawSignedHeaders string, r *http.Request, skipPrefixCheck bool) ([]string, error) {
	if !skipPrefixCheck {
		rawSignedHeaders = trimSpaceLeft(rawSignedHeaders) // SDKs such as AWS SDK for Go add space here
		if !strings.HasPrefix(rawSignedHeaders, v4AuthorizationHeaderSignedHeadersPrefix) {
			return nil, nestError(
				ErrAuthorizationHeaderMalformed,
				"the SignedHeaders parameter is missing",
			)
		}
		rawSignedHeaders = rawSignedHeaders[len(v4AuthorizationHeaderSignedHeadersPrefix):]
	}

	signedHeaders := strings.Split(rawSignedHeaders, ";")
	signedHeadersLookup := make(map[string]struct{})

	var (
		hostFound      bool
		previousHeader string
	)
	for _, header := range signedHeaders {
		if header != strings.ToLower(header) {
			return nil, nestError(
				ErrAuthorizationHeaderMalformed,
				"the SignedHeaders parameter contains a header that is not lowercase: %s", header,
			)
		}
		if header < previousHeader {
			return nil, nestError(
				ErrAuthorizationHeaderMalformed,
				"the SignedHeaders parameter contains headers that are not sorted: %s < %s", header, previousHeader,
			)
		}

		if header == headerHost {
			hostFound = true
		} else if len(headerValues(r, header)) == 0 {
			return nil, nestError(
				ErrMissingSecurityHeader,
				"the %s signed header is not present in the request", header,
			)
		}

		previousHeader, signedHeadersLookup[header] = header, struct{}{}
	}

	if !hostFound {
		return nil, nestError(
			ErrMissingSecurityHeader,
			"the SignedHeaders parameter does not contain the host header",
		)
	}

	for key := range r.Header {
		if strings.EqualFold(key, headerXAmzContentSha256) {
			continue
		}
		if strings.EqualFold(key, headerContentMD5) {
			if _, ok := signedHeadersLookup[headerContentMD5]; !ok {
				return nil, nestError(
					ErrUnsignedHeader,
					"the SignedHeaders parameter does not contain the %s header", headerContentMD5,
				)
			}
		}
		if k := strings.ToLower(key); strings.HasPrefix(k, xAmzHeaderPrefix) {
			if _, ok := signedHeadersLookup[k]; !ok {
				return nil, nestError(
					ErrUnsignedHeader,
					"the SignedHeaders parameter does not contain the %s header", k,
				)
			}
		}
	}

	return signedHeaders, nil
}

func (v4 *V4[T]) parseSignature(rawSignature string, skipPrefixCheck bool) (signatureV4, error) {
	if !skipPrefixCheck {
		rawSignature = trimSpaceLeft(rawSignature) // SDKs such as AWS SDK for Go add space here
		if !strings.HasPrefix(rawSignature, v4AuthorizationHeaderSignaturePrefix) {
			return nil, nestError(
				ErrAuthorizationHeaderMalformed,
				"the Signature parameter is missing",
			)
		}
		rawSignature = rawSignature[len(v4AuthorizationHeaderSignaturePrefix):]
	}

	signature, err := newSignatureV4FromEncoded([]byte(rawSignature))
	if err != nil {
		return nil, nestError(
			ErrInvalidSignature,
			"the Signature parameter does not contain a valid signature: %w", err,
		)
	}

	return signature, nil
}

type v4ParsedAuthorization struct {
	signingAlgo   v4SigningAlgorithm
	credential    parsedCredential
	signedHeaders []string
	signature     signatureV4
}

func (v4 *V4[T]) parseAuthorization(rawAuthorization string, expectedDate time.Time, r *http.Request) (v4ParsedAuthorization, error) {
	rawAlgorithm, afterAlgorithm, ok := strings.Cut(rawAuthorization, " ")
	if !ok {
		return v4ParsedAuthorization{}, nestError(
			ErrAuthorizationHeaderMalformed,
			"the %s header does not contain expected parts", headerAuthorization,
		)
	}

	signingAlgo, err := v4.parseSigningAlgo(rawAlgorithm)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	pairs := strings.SplitN(afterAlgorithm, ",", 3)

	if len(pairs) != 3 {
		return v4ParsedAuthorization{}, nestError(
			ErrAuthorizationHeaderMalformed,
			"the %s header does not contain expected key=value pairs", headerAuthorization,
		)
	}

	credential, err := v4.parseCredential(pairs[0], expectedDate, false, ErrAuthorizationHeaderMalformed)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	signedHeaders, err := v4.parseSignedHeaders(pairs[1], r, false)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	signature, err := v4.parseSignature(pairs[2], false)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	return v4ParsedAuthorization{
		signingAlgo:   signingAlgo,
		credential:    credential,
		signedHeaders: signedHeaders,
		signature:     signature,
	}, nil
}

func (v4 *V4[T]) parseAuthorizationFromQuery(query url.Values, expectedDate time.Time, r *http.Request) (v4ParsedAuthorization, error) {
	signingAlgo, err := v4.parseSigningAlgo(query.Get(queryXAmzAlgorithm))
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	credential, err := v4.parseCredential(query.Get(queryXAmzCredential), expectedDate, true, ErrAuthorizationQueryParametersError)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	signedHeaders, err := v4.parseSignedHeaders(query.Get(queryXAmzSignedHeaders), r, true)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	signature, err := v4.parseSignature(query.Get(queryXAmzSignature), true)
	if err != nil {
		return v4ParsedAuthorization{}, err
	}

	return v4ParsedAuthorization{
		signingAlgo:   signingAlgo,
		credential:    credential,
		signedHeaders: signedHeaders,
		signature:     signature,
	}, nil
}

type parsedXAmzContentSHA256 struct {
	unsigned             bool
	streaming            bool
	signingAlgo          v4SigningAlgorithm
	trailer              bool
	decodedContentLength int64

	sumRequest ChecksumRequest
	invalid    bool
}

func (v4 *V4[T]) decodedContentLength(headers http.Header) (int64, error) {
	rawDecodedContentLength := headers.Get(headerXAmzDecodedContentLength)
	if rawDecodedContentLength == "" {
		return 0, nestError(
			ErrMissingSecurityHeader,
			"the %s header is missing", headerXAmzDecodedContentLength,
		)
	}

	decodedContentLength, err := strconv.ParseInt(rawDecodedContentLength, 10, 64)
	if err != nil || decodedContentLength < 0 {
		return 0, ErrInvalidXAmzDecodedContentLength
	}

	cl := headers.Get(headerContentLength)
	te := headers.Get(headerTransferEncoding)
	if cl != "" && (te != "" && te != "identity") {
		return 0, ErrContentLengthWithTransferEncoding
	} else if cl == "" && te == "identity" {
		return 0, nestError(
			ErrMissingContentLength,
			"the %s header is missing", headerContentLength,
		)
	}

	return decodedContentLength, nil
}

func (v4 *V4[T]) parseXAmzContentSHA256(rawXAmzContentSHA256 string, headers http.Header) (parsedXAmzContentSHA256, error) {
	switch rawXAmzContentSHA256 {
	case unsignedPayload:
		return parsedXAmzContentSHA256{
			unsigned: true,
		}, nil
	case streamingUnsignedPayloadTrailer:
		length, err := v4.decodedContentLength(headers)
		if err != nil {
			return parsedXAmzContentSHA256{}, err
		}
		return parsedXAmzContentSHA256{
			unsigned:             true,
			streaming:            true,
			trailer:              true,
			decodedContentLength: length,
		}, nil
	case streamingAWS4HMACSHA256Payload:
		length, err := v4.decodedContentLength(headers)
		if err != nil {
			return parsedXAmzContentSHA256{}, err
		}
		return parsedXAmzContentSHA256{
			streaming:            true,
			signingAlgo:          algorithmHMACSHA256,
			decodedContentLength: length,
		}, nil
	case streamingAWS4HMACSHA256PayloadTrailer:
		length, err := v4.decodedContentLength(headers)
		if err != nil {
			return parsedXAmzContentSHA256{}, err
		}
		return parsedXAmzContentSHA256{
			streaming:            true,
			signingAlgo:          algorithmHMACSHA256,
			trailer:              true,
			decodedContentLength: length,
		}, nil
	case streamingAWS4ECDSAP256SHA256Payload, streamingAWS4ECDSAP256SHA256PayloadTrailer:
		return parsedXAmzContentSHA256{}, nestError(
			ErrNotImplemented,
			"(streaming) calculation using the AWS4-ECDSA-P256-SHA256 algorithm is not implemented yet",
		)
	}

	sumRequest, err := NewChecksumRequest(algorithmHashedPayload, rawXAmzContentSHA256)
	if err != nil {
		return parsedXAmzContentSHA256{}, ErrInvalidXAmzContentSHA256
	}

	return parsedXAmzContentSHA256{
		sumRequest: sumRequest,
	}, nil
}

func (v4 *V4[T]) parsePresignedXAmzContentSHA256(rawXAmzContentSHA256 string) parsedXAmzContentSHA256 {
	if rawXAmzContentSHA256 == unsignedPayload {
		return parsedXAmzContentSHA256{unsigned: true}
	}
	sumRequest, err := NewChecksumRequest(algorithmHashedPayload, rawXAmzContentSHA256)
	if err != nil {
		return parsedXAmzContentSHA256{invalid: true}
	}
	return parsedXAmzContentSHA256{sumRequest: sumRequest}
}

func (v4 *V4[T]) canonicalRequestHash(r *http.Request, query url.Values, signedHeaders []string, hashedPayload string) []byte {
	b := newHashBuilder(sha256.New)

	// http verb
	b.WriteString(r.Method)
	b.WriteByte(lf)
	// canonical uri
	b.WriteString(uriEncode(r.URL.Path, true))
	b.WriteByte(lf)
	// canonical query string
	encodedQuery := make(url.Values, len(query))
	for key, values := range query {
		encodedKey := uriEncode(key, false)
		for _, value := range values {
			encodedQuery[encodedKey] = append(encodedQuery[encodedKey], uriEncode(value, false))
		}
		slices.Sort(encodedQuery[encodedKey])
	}
	queryParams := slices.Collect(maps.Keys(encodedQuery))
	slices.Sort(queryParams)
	first := true
	for _, p := range queryParams {
		for _, v := range encodedQuery[p] {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(p)
			b.WriteByte('=')
			b.WriteString(v)
		}
	}
	b.WriteByte(lf)
	// canonical headers
	//
	// NOTE: parseSignedHeaders already ensured that signedHeaders are
	// lowercase and sorted.
	for _, name := range signedHeaders {
		if name == headerHost {
			b.WriteString(name)
			b.WriteByte(':')
			b.WriteString(strings.TrimSpace(r.Host))
			b.WriteByte(lf)
			continue
		}
		b.WriteString(name)
		b.WriteByte(':')
		for i, v := range headerValues(r, name) {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonicalV4HeaderValue(v))
		}
		b.WriteByte(lf)
	}
	b.WriteByte(lf)
	// signed headers
	//
	// NOTE: parseSignedHeaders already ensured that signedHeaders are
	// lowercase and sorted.
	for i, h := range signedHeaders {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(h)
	}
	b.WriteByte(lf)
	// hashed payload
	b.WriteString(hashedPayload)

	return b.Sum()
}

func (v4 *V4[T]) calculatePostSignature(data signatureV4Data, secretAccessKey string) signatureV4 {
	if data.algorithm == algorithmECDSAP256SHA256 { // this won't happen; check anyway
		panic("not implemented")
	}

	key := signingKeyHMACSHA256(secretAccessKey, data.scope.date, data.scope.region, data.scope.service)

	h := hmac.New(sha256.New, key)
	h.Write(data.digest)

	return h.Sum(nil)
}

func (v4 *V4[T]) verifyPost(ctx context.Context, form PostForm) (v4VerifiedData[T], error) {
	rawDate := form.Get(queryXAmzDate).Value

	parsedDateTime, err := parseTimeWithFormats(rawDate, []string{timeFormatISO8601})
	if err != nil {
		return v4VerifiedData[T]{}, ErrInvalidPOSTDate
	}

	// S3 doesn't check that a POST policy's date has passed. Allowing the clock skew of other requests
	// keeps a form signed by a client whose clock is a little ahead usable.
	if v4.now().Add(maxRequestTimeSkew).Before(parsedDateTime) {
		return v4VerifiedData[T]{}, ErrRequestNotYetValid
	}

	signingAlgo, err := v4.parseSigningAlgo(form.Get(queryXAmzAlgorithm).Value)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	credential, err := v4.parseCredential(form.Get(queryXAmzCredential).Value, parsedDateTime, true, ErrAuthorizationHeaderMalformed)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	signature, err := v4.parseSignature(form.Get(queryXAmzSignature).Value, true)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	policy := form.Get(formNamePolicy).Value
	if policy == "" {
		return v4VerifiedData[T]{}, ErrMissingPOSTPolicy
	}

	secretAccessKey, data, err := v4.provider.Provide(ctx, credential.accessKeyID)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	if !v4.calculatePostSignature(signatureV4Data{
		algorithm:       signingAlgo,
		algorithmSuffix: algorithmSuffixNone,
		dateTime:        rawDate,
		scope:           credential.scope,
		previous:        nil,
		digest:          []byte(policy),
	}, secretAccessKey).compare(signature) {
		return v4VerifiedData[T]{}, ErrSignatureDoesNotMatch
	}

	return v4VerifiedData[T]{
		dateTime:        rawDate,
		credential:      credential,
		options:         parsedXAmzContentSHA256{unsigned: true},
		secretAccessKey: secretAccessKey,
		authData:        data,
		seedSignature:   signature,
	}, nil
}

func (v4 *V4[T]) verify(r *http.Request) (v4VerifiedData[T], error) {
	rawDate, parsedDateTime, err := v4.parseTime(r.Header)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	if parsedDateTime.Unix() < 0 {
		return v4VerifiedData[T]{}, ErrInvalidDateHeader
	}
	if timeSkewExceeded(v4.now, parsedDateTime, maxRequestTimeSkew) {
		return v4VerifiedData[T]{}, ErrRequestTimeTooSkewed
	}

	authorization, err := v4.parseAuthorization(r.Header.Get(headerAuthorization), parsedDateTime, r)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	rawXAmzContentSHA256 := r.Header.Get(headerXAmzContentSha256)
	if rawXAmzContentSHA256 == "" {
		return v4VerifiedData[T]{}, nestError(
			ErrMissingSecurityHeader,
			"the %s header is missing", headerXAmzContentSha256,
		)
	}

	options, err := v4.parseXAmzContentSHA256(rawXAmzContentSHA256, r.Header)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	secretAccessKey, data, err := v4.provider.Provide(r.Context(), authorization.credential.accessKeyID)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	canonicalRequestHash := v4.canonicalRequestHash(r, r.URL.Query(), authorization.signedHeaders, rawXAmzContentSHA256)

	signature := calculateSignatureV4(signatureV4Data{
		algorithm:       authorization.signingAlgo,
		algorithmSuffix: algorithmSuffixNone,
		dateTime:        rawDate,
		scope:           authorization.credential.scope,
		previous:        nil,
		digest:          canonicalRequestHash,
	}, secretAccessKey)

	if !signature.compare(authorization.signature) {
		return v4VerifiedData[T]{}, ErrSignatureDoesNotMatch
	}

	return v4VerifiedData[T]{
		dateTime:        rawDate,
		credential:      authorization.credential,
		options:         options,
		secretAccessKey: secretAccessKey,
		authData:        data,
		seedSignature:   signature,
	}, nil
}

func (v4 *V4[T]) verifyPresigned(r *http.Request, query url.Values) (v4VerifiedData[T], error) {
	expires, err := strconv.ParseInt(query.Get(queryXAmzExpires), 10, 64)
	if err != nil {
		return v4VerifiedData[T]{}, ErrInvalidPresignedExpiration
	}

	if expires < 0 {
		return v4VerifiedData[T]{}, ErrNegativePresignedExpiration
	} else if expires > 604800 {
		return v4VerifiedData[T]{}, ErrPresignedExpirationTooLarge
	}

	rawDate := query.Get(queryXAmzDate)

	parsedDateTime, err := parseTimeWithFormats(rawDate, []string{timeFormatISO8601})
	if err != nil {
		return v4VerifiedData[T]{}, ErrInvalidPresignedDate
	}

	// Like S3, a URL dated up to the allowed clock skew ahead is valid.
	if now := v4.now(); now.Add(maxRequestTimeSkew).Before(parsedDateTime) {
		return v4VerifiedData[T]{}, ErrRequestNotYetValid
	} else if now.After(parsedDateTime.Add(time.Duration(expires) * time.Second)) {
		return v4VerifiedData[T]{}, ErrRequestExpired
	}

	authorization, err := v4.parseAuthorizationFromQuery(query, parsedDateTime, r)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	secretAccessKey, data, err := v4.provider.Provide(r.Context(), authorization.credential.accessKeyID)
	if err != nil {
		return v4VerifiedData[T]{}, err
	}

	rawXAmzContentSHA256 := r.Header.Get(headerXAmzContentSha256)
	if rawXAmzContentSHA256 == "" {
		rawXAmzContentSHA256 = unsignedPayload
	}
	options := v4.parsePresignedXAmzContentSHA256(rawXAmzContentSHA256)

	query.Del(queryXAmzSignature)
	canonicalRequestHash := v4.canonicalRequestHash(r, query, authorization.signedHeaders, rawXAmzContentSHA256)

	signature := calculateSignatureV4(signatureV4Data{
		algorithm:       authorization.signingAlgo,
		algorithmSuffix: algorithmSuffixNone,
		dateTime:        rawDate,
		scope:           authorization.credential.scope,
		previous:        nil,
		digest:          canonicalRequestHash,
	}, secretAccessKey)

	if !signature.compare(authorization.signature) {
		return v4VerifiedData[T]{}, ErrSignatureDoesNotMatch
	}

	return v4VerifiedData[T]{
		dateTime:        rawDate,
		credential:      authorization.credential,
		options:         options,
		secretAccessKey: secretAccessKey,
		authData:        data,
		seedSignature:   signature,
	}, nil
}

// Verify verifies the AWS Signature Version 4 for the given request and
// returns a verified request.
func (v4 *V4[T]) Verify(r *http.Request) (*V4VerifiedRequest[T], error) {
	typ, params, err := mime.ParseMediaType(r.Header.Get(headerContentType))
	if err != nil {
		typ = ""
	}

	if r.Method == http.MethodPost && typ == "multipart/form-data" {
		file, form, err := parseMultipartFormUntilFile(r.Body, params["boundary"])
		if err != nil {
			return nil, nestError(ErrMalformedPOSTRequest, "parse multipart form: %w", err)
		}
		data, err := v4.verifyPost(r.Context(), form)
		if err != nil {
			return nil, err
		}
		return newV4VerifiedRequestWithForm(file, data, form)
	} else if r.Header.Get(headerAuthorization) != "" {
		data, err := v4.verify(r)
		if err != nil {
			return nil, err
		}
		return newV4VerifiedRequest(r.Body, data)
	} else if query := r.URL.Query(); query.Has(queryXAmzAlgorithm) {
		data, err := v4.verifyPresigned(r, query)
		if err != nil {
			return nil, err
		}
		return newV4VerifiedRequest(r.Body, data)
	}

	return nil, ErrAccessDenied
}
