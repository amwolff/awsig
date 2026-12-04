package awsig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/zeebo/assert"
)

const (
	testDefaultRegion    = "us-east-1"
	testDefaultService   = "s3"
	testBogusSignatureV4 = "0000000000000000000000000000000000000000000000000000000000000000"
)

type v4Verifier[T any] struct {
	v4 *V4[T]
}

func (v *v4Verifier[T]) Verify(r *http.Request, _ string) (*V4VerifiedRequest[T], error) {
	return v.v4.Verify(r)
}

var newV4 = func(provider CredentialsProvider[exampleAuthData], now func() time.Time) verifier[*V4VerifiedRequest[exampleAuthData]] {
	v4 := NewV4(provider, V4Config{
		Region:  testDefaultRegion,
		Service: testDefaultService,
	})
	v4.now = now
	return &v4Verifier[exampleAuthData]{v4: v4}
}

func TestV4(t *testing.T) {
	testV4(t, newV4)
}

func FuzzV4(f *testing.F) {
	const (
		accessKeyID     = "AKIAIOSFODNN7EXAMPLE"
		secretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)

	f.Add(accessKeyID, secretAccessKey, uint(0), []byte(nil), "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature="+testBogusSignatureV4, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0, 0)
	f.Add(accessKeyID, secretAccessKey, uint(3), []byte("a;chunk-signature="+testBogusSignatureV4+"\r\n0123456789\r\n0;chunk-signature="+testBogusSignatureV4+"\r\n"), "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length,Signature="+testBogusSignatureV4, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", 180, 10)

	now := dummyNow(2013, time.May, 24, 0, 0, 0)

	f.Fuzz(func(t *testing.T, accessKeyID, secretAccessKey string, methodIdx uint, body []byte, authorization, contentSHA256 string, contentLength, decodedContentLength int) {
		req := httptest.NewRequest(httpMethodByIdx(methodIdx), "https://examplebucket.s3.amazonaws.com/test.txt", bytes.NewReader(body))
		req.Header.Add("Authorization", authorization)
		switch contentSHA256 {
		case streamingUnsignedPayloadTrailer, streamingAWS4HMACSHA256Payload, streamingAWS4HMACSHA256PayloadTrailer:
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", strconv.Itoa(decodedContentLength))
		}
		req.Header.Add("Content-Length", strconv.Itoa(contentLength))
		req.Header.Add("x-amz-content-sha256", contentSHA256)
		req.Header.Add("x-amz-date", "20130524T000000Z")

		provider := simpleCredentialsProvider{
			accessKeyID:     accessKeyID,
			secretAccessKey: secretAccessKey,
		}

		_, err := newV4(provider, now).Verify(req, "")
		assert.Error(t, err)
	})
}

func FuzzV4Reader(f *testing.F) {
	f.Add([]byte("a;chunk-signature="+testBogusSignatureV4+"\r\n0123456789\r\n0;chunk-signature="+testBogusSignatureV4+"\r\n"), false, false, int64(10))
	f.Add([]byte("a\r\n0123456789\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n"), true, true, int64(10))
	f.Add([]byte("a\r\n0123456789\r\n0\r\nx-amz-checksum-crc32:poTHxg==\r\n\r\n"), true, true, int64(10))
	f.Add([]byte("-1\r\n"), true, false, int64(-1))

	f.Fuzz(func(t *testing.T, body []byte, unsigned, trailer bool, decodedContentLength int64) {
		vr, err := newV4VerifiedRequest(bytes.NewReader(body), v4VerifiedData[any]{
			dateTime: "20130524T000000Z",
			credential: parsedCredential{
				scope: scope{
					date:    "20130524",
					region:  testDefaultRegion,
					service: testDefaultService,
				},
			},
			options: parsedXAmzContentSHA256{
				unsigned:             unsigned,
				streaming:            true,
				signingAlgo:          algorithmHMACSHA256,
				trailer:              trailer,
				decodedContentLength: decodedContentLength,
			},
			secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		})
		assert.NoError(t, err)

		var reqs []ChecksumRequest
		if trailer {
			cr, err := NewTrailingChecksumRequest(AlgorithmCRC32)
			assert.NoError(t, err)
			reqs = append(reqs, cr)
		}

		r, err := vr.Reader(reqs...)
		if err != nil {
			return
		}

		if _, err = io.Copy(io.Discard, r); err != nil {
			return
		} else if !unsigned {
			// it's almost certain that something's wrong if that copy
			// has succeeded.
			t.Errorf("succeeded? with %x, %t, %t, %d", body, unsigned, trailer, decodedContentLength)
		}
	})
}

func testV4[T VerifiedRequest[exampleAuthData]](t *testing.T, newV4 func(CredentialsProvider[exampleAuthData], func() time.Time) verifier[T]) {
	const accessKeyID = "AKIAIOSFODNN7EXAMPLE"

	provider := simpleCredentialsProvider{
		accessKeyID:     accessKeyID,
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}

	now := dummyNow(2013, time.May, 24, 0, 0, 0)
	v4 := newV4(provider, now)

	putContent := "Welcome to Amazon S3."
	putContentSHA256 := "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"

	t.Run("single chunk", func(t *testing.T) {
		t.Run("GET Object", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
			req.Header.Add("Range", "bytes=0-9")
			req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
			req.Header.Add("x-amz-date", "20130524T000000Z")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			r, err := vr.Reader()
			assert.NoError(t, err)

			p := make([]byte, 32*1024)
			n, err := r.Read(p)
			assert.That(t, n == 0)
			assert.That(t, errors.Is(err, io.EOF))
		})
		t.Run("PUT Object", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test$file.text", strings.NewReader(putContent))
			req.Header.Add("Date", "Fri, 24 May 2013 00:00:00 GMT")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Add("x-amz-content-sha256", "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			r, err := vr.Reader()
			assert.NoError(t, err)

			b, err := io.ReadAll(r)
			assert.NoError(t, err)
			assert.Equal(t, putContent, string(b))
		})
		t.Run("GET Bucket Lifecycle", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?lifecycle", nil)
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			r, err := vr.Reader()
			assert.NoError(t, err)

			p := make([]byte, 32*1024)
			n, err := r.Read(p)
			assert.That(t, n == 0)
			assert.That(t, errors.Is(err, io.EOF))
		})
		t.Run("Get Bucket (List Objects)", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			r, err := vr.Reader()
			assert.NoError(t, err)

			p := make([]byte, 32*1024)
			n, err := r.Read(p)
			assert.That(t, n == 0)
			assert.That(t, errors.Is(err, io.EOF))
		})
	})
	t.Run("multiple chunks", func(t *testing.T) {
		// The chunks without the final chunk's terminating CRLF.
		chunks := "10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n" +
			strings.Repeat("a", 65536) + "\r\n" +
			"400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n" +
			strings.Repeat("a", 1024) + "\r\n" +
			"0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n"
		newRequest := func(body io.Reader) *http.Request {
			req := httptest.NewRequest(http.MethodPut, "https://s3.amazonaws.com/examplebucket/chunkObject.txt", body)
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")
			req.Header.Add("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "66560")
			req.Header.Add("Content-Length", "66824")
			return req
		}
		t.Run("PUT Object", func(t *testing.T) {
			// The final chunk's empty data is CRLF-terminated, which Content-Length counts.
			vr, err := v4.Verify(newRequest(strings.NewReader(chunks+"\r\n")), "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			r, err := vr.Reader()
			assert.NoError(t, err)

			b, err := io.ReadAll(r)
			assert.NoError(t, err)
			assert.Equal(t, bytes.Repeat([]byte{'a'}, 65*1024), b)
		})
		t.Run("final chunk endings", func(t *testing.T) {
			// S3 answers IncompleteBody to all of these, including data after the CRLF.
			for _, tt := range []struct {
				ending string
				want   error
			}{
				{"", io.ErrUnexpectedEOF},
				{"\r", io.ErrUnexpectedEOF},
				{"\n", io.ErrUnexpectedEOF},
				{"ab", io.ErrUnexpectedEOF},
				{"\n\n", io.ErrUnexpectedEOF},
				{"\rx", io.ErrUnexpectedEOF},
				{"ab\r\n", io.ErrUnexpectedEOF},
				{"\r\nxyz", io.ErrUnexpectedEOF},
				{"\r\n\r\n", io.ErrUnexpectedEOF},
			} {
				vr, err := v4.Verify(newRequest(strings.NewReader(chunks+tt.ending)), "")
				assert.NoError(t, err)

				r, err := vr.Reader()
				assert.NoError(t, err)

				_, err = io.ReadAll(r)
				assert.That(t, errors.Is(err, tt.want))
			}
		})
		t.Run("malformed chunks", func(t *testing.T) {
			// S3 answers IncompleteBody to a malformed size line or chunk ending, but
			// SignatureDoesNotMatch when a signature isn't followed by CRLF.
			for _, tt := range []struct {
				name string
				body string
				want error
			}{
				{"size that isn't hex", strings.Replace(chunks, "10000;", "zz;", 1), io.ErrUnexpectedEOF},
				{"size without a signature", strings.Replace(chunks, "10000;", "10000\r\n", 1), io.ErrUnexpectedEOF},
				{"size line without a separator", strings.Repeat("1", 40), io.ErrUnexpectedEOF},
				{"data that doesn't end in CRLF", strings.Replace(chunks, "\r\n400;", "ab400;", 1), io.ErrUnexpectedEOF},
				{"signature that isn't followed by CRLF", strings.Replace(chunks, "\r\n", "ab", 1), ErrSignatureDoesNotMatch},
			} {
				t.Run(tt.name, func(t *testing.T) {
					vr, err := v4.Verify(newRequest(strings.NewReader(tt.body)), "")
					assert.NoError(t, err)

					r, err := vr.Reader()
					assert.NoError(t, err)

					_, err = io.ReadAll(r)
					assert.That(t, errors.Is(err, tt.want))
				})
			}
		})
		t.Run("read error after the final chunk", func(t *testing.T) {
			errRead := errors.New("read error")
			vr, err := v4.Verify(newRequest(io.MultiReader(strings.NewReader(chunks+"\r\n"), iotest.ErrReader(errRead))), "")
			assert.NoError(t, err)

			r, err := vr.Reader()
			assert.NoError(t, err)

			_, err = io.ReadAll(r)
			assert.That(t, errors.Is(err, errRead))
		})
	})
	t.Run("trailing headers", func(t *testing.T) {
		t.Run("signed", func(t *testing.T) {
			body := bytes.NewBuffer(nil)
			body.WriteString("10000;chunk-signature=b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2\r\n")
			for range 65536 {
				body.WriteByte('a')
			}
			body.WriteString("\r\n")
			body.WriteString("400;chunk-signature=1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7\r\n")
			for range 1024 {
				body.WriteByte('a')
			}
			body.WriteString("\r\n")
			body.WriteString("0;chunk-signature=2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992\r\n")
			body.WriteString("x-amz-checksum-crc32c:sOO8/Q==\r\n")
			body.WriteString("x-amz-trailer-signature:d81f82fc3505edab99d459891051a732e8730629a2e4a59689829ca17fe2e435\r\n")
			body.WriteString("\r\n")

			req := httptest.NewRequest(http.MethodPut, "https://s3.amazonaws.com/examplebucket/chunkObject.txt", body)
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class;x-amz-trailer,Signature=106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e")
			req.Header.Add("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER")
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "66560")
			req.Header.Add("x-amz-trailer", "x-amz-checksum-crc32c")
			req.Header.Add("Content-Length", "66946")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			cr, err := NewTrailingChecksumRequest(AlgorithmCRC32C)
			assert.NoError(t, err)

			r, err := vr.Reader(cr)
			assert.NoError(t, err)

			b, err := io.ReadAll(r)
			assert.NoError(t, err)
			assert.Equal(t, bytes.Repeat([]byte{'a'}, 65*1024), b)

			checksums, err := r.Checksums()
			assert.NoError(t, err)
			assert.Equal(t, map[ChecksumAlgorithm][]byte{
				AlgorithmCRC32C: {0xb0, 0xe3, 0xbc, 0xfd},
				AlgorithmMD5:    {0xda, 0x0d, 0x2e, 0x17, 0xcd, 0x5a, 0x8f, 0x14, 0x63, 0x3c, 0x6b, 0x4a, 0xeb, 0xad, 0x7e, 0x02},
			}, checksums)
		})
		t.Run("unsigned", func(t *testing.T) {
			body := bytes.NewBuffer(nil)
			body.WriteString("2000\r\n")
			for range 8192 {
				body.WriteByte('a')
			}
			body.WriteString("\r\n")
			body.WriteString("2000\r\n")
			for range 8192 {
				body.WriteByte('a')
			}
			body.WriteString("\r\n")
			body.WriteString("400\r\n")
			for range 1024 {
				body.WriteByte('a')
			}
			body.WriteString("\r\n")
			body.WriteString("0\r\n")
			body.WriteString("x-amz-checksum-crc32:s3SFCQ==\n\r\n\r\n")

			req := httptest.NewRequest(http.MethodPut, "https://amzn-s3-demo-bucket.s3.amazonaws.com/Key+", body)
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "17408")
			req.Header.Add("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
			req.Header.Add("x-amz-trailer", "x-amz-checksum-crc32")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature=8fdf2b7a7005b82789d2a9cec832705457298e8a6a908f8c85f17e44c707aa64")
			req.Header.Add("Content-Length", strconv.Itoa(body.Len()))
			req.Header.Add("x-amz-date", "20130524T000000Z")

			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)
			assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

			cr, err := NewTrailingChecksumRequest(AlgorithmCRC32)
			assert.NoError(t, err)

			r, err := vr.Reader(cr)
			assert.NoError(t, err)

			b, err := io.ReadAll(r)
			assert.NoError(t, err)
			assert.Equal(t, bytes.Repeat([]byte{'a'}, 17*1024), b)

			checksums, err := r.Checksums()
			assert.NoError(t, err)
			assert.Equal(t, map[ChecksumAlgorithm][]byte{
				AlgorithmCRC32: {0xb3, 0x74, 0x85, 0x09},
				AlgorithmMD5:   {0xdd, 0x1b, 0x90, 0x4c, 0x0c, 0x06, 0xf8, 0x01, 0x56, 0xc1, 0x38, 0x10, 0xa0, 0x4d, 0xbb, 0x94},
			}, checksums)
		})
	})
	t.Run("malformed trailing headers", func(t *testing.T) {
		const minChunkSize = 8192
		chunk := bytes.Repeat([]byte{'a'}, minChunkSize)

		unsignedChunks := func(sizes ...int) []byte {
			var buf bytes.Buffer
			for _, size := range sizes {
				fmt.Fprintf(&buf, "%x\r\n", size)
				buf.Write(chunk[:size])
				buf.WriteString("\r\n")
			}
			buf.WriteString("0\r\n")
			return buf.Bytes()
		}
		bodyNoTrailer := unsignedChunks(minChunkSize, minChunkSize, minChunkSize/8)

		newUnsignedRequest := func(body []byte) *http.Request {
			req := httptest.NewRequest(http.MethodPut, "https://amzn-s3-demo-bucket.s3.amazonaws.com/Key+", bytes.NewReader(body))
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "17408")
			req.Header.Add("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
			req.Header.Add("x-amz-trailer", "x-amz-checksum-crc32")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature=8fdf2b7a7005b82789d2a9cec832705457298e8a6a908f8c85f17e44c707aa64")
			req.Header.Add("Content-Length", strconv.Itoa(len(body)))
			req.Header.Add("x-amz-date", "20130524T000000Z")
			return req
		}
		newUnsignedTrailerRequest := func(trailer string) *http.Request {
			return newUnsignedRequest(append(slices.Clone(bodyNoTrailer), trailer...))
		}

		readAll := func(t *testing.T, req *http.Request, algo ChecksumAlgorithm) error {
			vr, err := v4.Verify(req, "")
			assert.NoError(t, err)

			cr, err := NewTrailingChecksumRequest(algo)
			assert.NoError(t, err)

			r, err := vr.Reader(cr)
			assert.NoError(t, err)

			_, err = io.ReadAll(r)
			return err
		}

		const (
			checksumHeader      = "x-amz-checksum-crc32:s3SFCQ==\r\n"
			wrongChecksumHeader = "x-amz-checksum-crc32:AAAAAA==\r\n"
		)

		for _, tt := range []struct {
			name        string
			trailer     string
			expectedErr error
		}{
			{
				name:    "valid",
				trailer: checksumHeader + "\r\n",
			},
			{
				name:        "wrong digest",
				trailer:     wrongChecksumHeader + "\r\n",
				expectedErr: ErrBadDigest,
			},
			{
				name:        "undeclared header",
				trailer:     "foo:bar\r\n\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "checksum algorithm mismatch",
				trailer:     "x-amz-checksum-sha256:pBELPefrHbQNv8FIDKm0K0FR1slpg/ujR9x6iXTIGwY=\r\n\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "invalid value",
				trailer:     "x-amz-checksum-crc32:!!!\r\n\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "empty value",
				trailer:     "x-amz-checksum-crc32:\r\n\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "value of another decoded size",
				trailer:     "x-amz-checksum-crc32:AAAAAAA=\r\n\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "value with non-zero padding bits",
				trailer:     "x-amz-checksum-crc32:s3SFCR==\r\n\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "no trailer",
				trailer:     "",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "empty trailer",
				trailer:     "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "whitespace-only line before header",
				trailer:     "\n\r\n" + checksumHeader + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "missing terminator",
				trailer:     checksumHeader,
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "extra header",
				trailer:     checksumHeader + "foo:bar\r\n\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "line without colon",
				trailer:     "foo\r\n\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "line too long",
				trailer:     "foo:" + strings.Repeat("a", 200) + "\r\n\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "header line ends in bare LF",
				trailer:     "x-amz-checksum-crc32:s3SFCQ==\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "whitespace-only line after header",
				trailer:     checksumHeader + "\n\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:    "header line ends in LF CRLF",
				trailer: "x-amz-checksum-crc32:s3SFCQ==\n\r\n\r\n",
			},
			{
				name:    "ignored bytes after terminator",
				trailer: checksumHeader + "\r\nfoo",
			},
			{
				name:    "uppercase header name",
				trailer: "X-Amz-Checksum-CRC32:s3SFCQ==\r\n\r\n",
			},
			{
				name:    "whitespace around colon",
				trailer: "x-amz-checksum-crc32 : s3SFCQ==\r\n\r\n",
			},
		} {
			t.Run("unsigned/"+tt.name, func(t *testing.T) {
				err := readAll(t, newUnsignedTrailerRequest(tt.trailer), AlgorithmCRC32)
				if tt.expectedErr == nil {
					assert.NoError(t, err)
				} else {
					assert.That(t, errors.Is(err, tt.expectedErr))
				}
				if tt.expectedErr == ErrInvalidTrailingChecksum {
					assert.That(t, errors.Is(err, ErrInvalidRequest))
				}
			})
		}

		// Like signed chunks, S3 answers IncompleteBody to a malformed chunk or a decoded length
		// that doesn't match, but InvalidChunkSizeError to a small chunk that another follows,
		// whatever the decoded length.
		replace := func(old, with string) []byte {
			return bytes.Replace(bodyNoTrailer, []byte(old), []byte(with), 1)
		}
		for _, tt := range []struct {
			name string
			body []byte
			want error
		}{
			{"size line ending in CR and another byte", replace("2000\r\n", "2000\rx"), io.ErrUnexpectedEOF},
			{"size with a signature", replace("2000\r\n", "2000;chunk-signature="+testBogusSignatureV4+"\r\n"), io.ErrUnexpectedEOF},
			{"data that doesn't end in CRLF", replace("\r\n2000", "ab2000"), io.ErrUnexpectedEOF},
			{"data shorter than the decoded length", unsignedChunks(minChunkSize, minChunkSize, minChunkSize/8-1), io.ErrUnexpectedEOF},
			{"data longer than the decoded length", unsignedChunks(minChunkSize, minChunkSize, minChunkSize/8+1), io.ErrUnexpectedEOF},
			{"small chunk that another follows", unsignedChunks(minChunkSize-1, minChunkSize, minChunkSize/8+2), ErrInvalidChunkSize},
			{"small chunk that a malformed size line follows", []byte("1fff\r\n" + strings.Repeat("a", minChunkSize-1) + "\r\nzz\r\n"), io.ErrUnexpectedEOF},
		} {
			t.Run("unsigned/"+tt.name, func(t *testing.T) {
				body := slices.Concat(tt.body, []byte(checksumHeader+"\r\n"))
				err := readAll(t, newUnsignedRequest(body), AlgorithmCRC32)
				assert.That(t, errors.Is(err, tt.want))
			})
		}

		const (
			finalChunkSignature = "2ca2aba2005185cf7159c6277faf83795951dd77a3a99e6e65d5c9f85863f992"
			secretAccessKey     = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		)
		var signedBody bytes.Buffer
		signedBody.WriteString("10000;chunk-signature=b474d8862b1487a5145d686f57f013e54db672cee1c953b3010fb58501ef5aa2\r\n")
		signedBody.Write(bytes.Repeat([]byte{'a'}, 65536))
		signedBody.WriteString("\r\n400;chunk-signature=1c1344b170168f8e65b41376b44b20fe354e373826ccbbe2c1d40a8cae51e5c7\r\n")
		signedBody.Write(bytes.Repeat([]byte{'a'}, 1024))
		signedBody.WriteString("\r\n0;chunk-signature=" + finalChunkSignature + "\r\n")

		newSignedTrailerRequest := func(trailer string) *http.Request {
			body := io.MultiReader(
				bytes.NewReader(signedBody.Bytes()),
				strings.NewReader(trailer),
			)
			req := httptest.NewRequest(http.MethodPut, "https://s3.amazonaws.com/examplebucket/chunkObject.txt", body)
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class;x-amz-trailer,Signature=106e2a8a18243abcf37539882f36619c00e2dfc72633413f02d3b74544bfeb8e")
			req.Header.Add("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER")
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "66560")
			req.Header.Add("x-amz-trailer", "x-amz-checksum-crc32c")
			req.Header.Add("Content-Length", strconv.Itoa(signedBody.Len()+len(trailer)))
			return req
		}

		signatureTrailer := func(canonicalHeaders string) string {
			previous, err := newSignatureV4FromEncoded([]byte(finalChunkSignature))
			assert.NoError(t, err)
			digest := sha256.Sum256([]byte(canonicalHeaders))
			return "x-amz-trailer-signature:" + calculateSignatureV4(signatureV4Data{
				algorithm:       algorithmHMACSHA256,
				algorithmSuffix: algorithmSuffixTrailer,
				dateTime:        "20130524T000000Z",
				scope:           scope{date: "20130524", region: testDefaultRegion, service: testDefaultService},
				previous:        previous,
				digest:          digest[:],
			}, secretAccessKey).String() + "\r\n"
		}

		canon := func(headerLine string) string {
			return strings.ReplaceAll(headerLine, "\r\n", "\n")
		}

		const (
			validChecksum    = "x-amz-checksum-crc32c:sOO8/Q==\r\n"
			wrongChecksum    = "x-amz-checksum-crc32c:AAAAAA==\r\n"
			undeclaredHeader = "foo:bar\r\n"
		)
		var (
			validSignature = signatureTrailer(canon(validChecksum))
			badSignature   = "x-amz-trailer-signature:" + testBogusSignatureV4 + "\r\n"
		)

		for _, tt := range []struct {
			name        string
			trailer     string
			expectedErr error
		}{
			{
				name:    "valid",
				trailer: validChecksum + validSignature + "\r\n",
			},
			{
				name:        "bad signature",
				trailer:     validChecksum + badSignature + "\r\n",
				expectedErr: ErrSignatureDoesNotMatch,
			},
			{
				name:        "wrong digest",
				trailer:     wrongChecksum + signatureTrailer(canon(wrongChecksum)) + "\r\n",
				expectedErr: ErrBadDigest,
			},
			{
				name:        "undeclared header",
				trailer:     undeclaredHeader + signatureTrailer(canon(undeclaredHeader)) + "\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name: "checksum algorithm mismatch",
				trailer: "x-amz-checksum-sha256:pBELPefrHbQNv8FIDKm0K0FR1slpg/ujR9x6iXTIGwY=\r\n" +
					signatureTrailer("x-amz-checksum-sha256:pBELPefrHbQNv8FIDKm0K0FR1slpg/ujR9x6iXTIGwY=\n") +
					"\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "invalid value",
				trailer:     "x-amz-checksum-crc32c:!!!\r\n" + signatureTrailer("x-amz-checksum-crc32c:!!!\n") + "\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "no trailer",
				trailer:     "",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "truncated signature",
				trailer:     validChecksum + validSignature[:40],
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "malformed signature",
				trailer:     validChecksum + "x-amz-trailer-signature:abc\r\n\r\n",
				expectedErr: ErrInvalidSignature,
			},
			{
				name:        "missing terminator",
				trailer:     validChecksum + validSignature,
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "bytes after signature instead of terminator",
				trailer:     validChecksum + validSignature + "foo",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "line too long",
				trailer:     "foo:" + strings.Repeat("a", 200) + "\r\n" + badSignature,
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:    "longest valid header line",
				trailer: " x-amz-checksum-crc32c : sOO8/Q== \r\n" + validSignature + "\r\n",
			},
			{
				name:        "header line one byte too long",
				trailer:     " x-amz-checksum-crc32c :  sOO8/Q== \r\n" + validSignature + "\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:    "longest valid signature line",
				trailer: validChecksum + " " + strings.Replace(strings.TrimSuffix(validSignature, "\r\n"), ":", " : ", 1) + " \r\n\r\n",
			},
			{
				name:        "signature line one byte too long",
				trailer:     validChecksum + " " + strings.Replace(strings.TrimSuffix(validSignature, "\r\n"), ":", " :  ", 1) + " \r\n\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "header line ends in bare LF",
				trailer:     "x-amz-checksum-crc32c:sOO8/Q==\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "whitespace-only line before signature",
				trailer:     validChecksum + "\n\r\n" + validSignature + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				// Not only is this case supported by S3's undocumented support for whitespace around
				// header keys and values, but support for it is explicitly declared in S3's docs.
				// https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html#trailing-checksums-trailer-chunk-format
				name:    "header line ends in LF CRLF",
				trailer: "x-amz-checksum-crc32c:sOO8/Q==\n\r\n" + validSignature + "\r\n",
			},
			{
				name:        "signature without header",
				trailer:     badSignature + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "header without signature",
				trailer:     validChecksum + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "header after signature",
				trailer:     validChecksum + validSignature + undeclaredHeader + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:        "second signature",
				trailer:     validChecksum + validSignature + badSignature + "\r\n",
				expectedErr: io.ErrUnexpectedEOF,
			},
			{
				name:    "ignored bytes after terminator",
				trailer: validChecksum + validSignature + "\r\nfoo",
			},
			{
				name: "uppercase header names",
				trailer: "X-Amz-Checksum-CRC32C:sOO8/Q==\r\n" +
					strings.Replace(validSignature, "x-amz-trailer-signature", "X-Amz-Trailer-Signature", 1) +
					"\r\n",
			},
			{
				name:    "whitespace around colon",
				trailer: "x-amz-checksum-crc32c : sOO8/Q==\r\n" + strings.Replace(validSignature, ":", " : ", 1) + "\r\n",
			},
			// S3 verifies the signature first and supports multiple trailing headers, always
			// returning ErrSignatureDoesNotMatch for bad signatures. However, we validate
			// trailing headers before signatures, resulting in different errors.
			{
				name:        "bad signature with undeclared header",
				trailer:     undeclaredHeader + badSignature + "\r\n",
				expectedErr: ErrMalformedTrailer,
			},
			{
				name:        "bad signature with invalid value",
				trailer:     "x-amz-checksum-crc32c:!!!\r\n" + badSignature + "\r\n",
				expectedErr: ErrInvalidTrailingChecksum,
			},
			{
				name:        "bad signature with multiple headers",
				trailer:     validChecksum + undeclaredHeader + badSignature + "\r\n",
				expectedErr: ErrMalformedTrailer,
			},
		} {
			t.Run("signed/"+tt.name, func(t *testing.T) {
				err := readAll(t, newSignedTrailerRequest(tt.trailer), AlgorithmCRC32C)
				if tt.expectedErr == nil {
					assert.NoError(t, err)
				} else {
					assert.That(t, errors.Is(err, tt.expectedErr))
				}
			})
		}

		t.Run("trailer payload without requested trailing checksum", func(t *testing.T) {
			vr, err := v4.Verify(newUnsignedTrailerRequest("x-amz-checksum-crc32:s3SFCQ==\r\n\r\n"), "")
			assert.NoError(t, err)

			_, err = vr.Reader()
			assert.That(t, err != nil && !errors.Is(err, ErrMalformedTrailer))
		})

		t.Run("trailing checksum requested without trailer payload", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "https://s3.amazonaws.com/examplebucket/chunkObject.txt", nil)
			req.Header.Add("x-amz-date", "20130524T000000Z")
			req.Header.Add("x-amz-storage-class", "REDUCED_REDUNDANCY")
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")
			req.Header.Add("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
			req.Header.Add("Content-Encoding", "aws-chunked")
			req.Header.Add("x-amz-decoded-content-length", "66560")
			req.Header.Add("Content-Length", "66824")

			presigned := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", nil)

			for _, req := range []*http.Request{req, presigned} {
				vr, err := v4.Verify(req, "")
				assert.NoError(t, err)

				cr, err := NewTrailingChecksumRequest(AlgorithmCRC32)
				assert.NoError(t, err)

				_, err = vr.Reader(cr)
				assert.That(t, errors.Is(err, ErrNoTrailer))
				assert.That(t, errors.Is(err, ErrInvalidRequest))
			}
		})
	})
	t.Run("presigned", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", nil)

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)
		assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

		r, err := vr.Reader()
		assert.NoError(t, err)

		p := make([]byte, 32*1024)
		n, err := r.Read(p)
		assert.That(t, n == 0)
		assert.That(t, errors.Is(err, io.EOF))
	})
	t.Run("presigned (POST)", func(t *testing.T) {
		file := []byte("Hello World!")
		body := bytes.NewBuffer(nil)

		mw := multipart.NewWriter(body)

		assert.NoError(t, mw.WriteField("key", "user/user1/${filename}"))
		assert.NoError(t, mw.WriteField("acl", "public-read"))
		assert.NoError(t, mw.WriteField("success_action_redirect", "http://sigv4examplebucket.s3.amazonaws.com/successful_upload.html"))
		assert.NoError(t, mw.WriteField("Content-Type", "image/jpeg"))
		assert.NoError(t, mw.WriteField("x-amz-meta-uuid", "14365123651274"))
		assert.NoError(t, mw.WriteField("x-amz-server-side-encryption", "AES256"))
		assert.NoError(t, mw.WriteField("X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request"))
		assert.NoError(t, mw.WriteField("X-Amz-Algorithm", "AWS4-HMAC-SHA256"))
		assert.NoError(t, mw.WriteField("X-Amz-Date", "20151229T000000Z"))
		assert.NoError(t, mw.WriteField("x-amz-meta-tag", ""))
		assert.NoError(t, mw.WriteField("Policy", "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLA0KICAiY29uZGl0aW9ucyI6IFsNCiAgICB7ImJ1Y2tldCI6ICJzaWd2NGV4YW1wbGVidWNrZXQifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8iXSwNCiAgICB7ImFjbCI6ICJwdWJsaWMtcmVhZCJ9LA0KICAgIHsic3VjY2Vzc19hY3Rpb25fcmVkaXJlY3QiOiAiaHR0cDovL3NpZ3Y0ZXhhbXBsZWJ1Y2tldC5zMy5hbWF6b25hd3MuY29tL3N1Y2Nlc3NmdWxfdXBsb2FkLmh0bWwifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sDQogICAgeyJ4LWFtei1tZXRhLXV1aWQiOiAiMTQzNjUxMjM2NTEyNzQifSwNCiAgICB7IngtYW16LXNlcnZlci1zaWRlLWVuY3J5cHRpb24iOiAiQUVTMjU2In0sDQogICAgWyJzdGFydHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sDQoNCiAgICB7IngtYW16LWNyZWRlbnRpYWwiOiAiQUtJQUlPU0ZPRE5ON0VYQU1QTEUvMjAxNTEyMjkvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LA0KICAgIHsieC1hbXotYWxnb3JpdGhtIjogIkFXUzQtSE1BQy1TSEEyNTYifSwNCiAgICB7IngtYW16LWRhdGUiOiAiMjAxNTEyMjlUMDAwMDAwWiIgfQ0KICBdDQp9"))
		assert.NoError(t, mw.WriteField("X-Amz-Signature", "8afdbf4008c03f22c2cd3cdb72e4afbb1f6a588f3255ac628749a66d7f09699e"))

		part, err := mw.CreateFormFile("file", "hello.txt")
		assert.NoError(t, err)
		_, err = io.Copy(part, bytes.NewReader(file))
		assert.NoError(t, err)

		assert.NoError(t, mw.Close())

		req := httptest.NewRequest(http.MethodPost, "http://sigv4examplebucket.s3.amazonaws.com/", body)
		req.Header.Add("Content-Type", mw.FormDataContentType())

		v4 := newV4(provider, dummyNow(2015, time.December, 29, 0, 0, 0))

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)
		assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)

		r, err := vr.Reader()
		assert.NoError(t, err)

		b, err := io.ReadAll(r)
		assert.NoError(t, err)
		assert.Equal(t, file, b)
	})
	t.Run("presigned (POST, not yet valid)", func(t *testing.T) {
		file := []byte("Hello World!")
		body := bytes.NewBuffer(nil)

		mw := multipart.NewWriter(body)

		assert.NoError(t, mw.WriteField("key", "user/user1/${filename}"))
		assert.NoError(t, mw.WriteField("acl", "public-read"))
		assert.NoError(t, mw.WriteField("success_action_redirect", "http://sigv4examplebucket.s3.amazonaws.com/successful_upload.html"))
		assert.NoError(t, mw.WriteField("Content-Type", "image/jpeg"))
		assert.NoError(t, mw.WriteField("x-amz-meta-uuid", "14365123651274"))
		assert.NoError(t, mw.WriteField("x-amz-server-side-encryption", "AES256"))
		assert.NoError(t, mw.WriteField("X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request"))
		assert.NoError(t, mw.WriteField("X-Amz-Algorithm", "AWS4-HMAC-SHA256"))
		assert.NoError(t, mw.WriteField("X-Amz-Date", "20151229T000000Z"))
		assert.NoError(t, mw.WriteField("x-amz-meta-tag", ""))
		assert.NoError(t, mw.WriteField("Policy", "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLA0KICAiY29uZGl0aW9ucyI6IFsNCiAgICB7ImJ1Y2tldCI6ICJzaWd2NGV4YW1wbGVidWNrZXQifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8iXSwNCiAgICB7ImFjbCI6ICJwdWJsaWMtcmVhZCJ9LA0KICAgIHsic3VjY2Vzc19hY3Rpb25fcmVkaXJlY3QiOiAiaHR0cDovL3NpZ3Y0ZXhhbXBsZWJ1Y2tldC5zMy5hbWF6b25hd3MuY29tL3N1Y2Nlc3NmdWxfdXBsb2FkLmh0bWwifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sDQogICAgeyJ4LWFtei1tZXRhLXV1aWQiOiAiMTQzNjUxMjM2NTEyNzQifSwNCiAgICB7IngtYW16LXNlcnZlci1zaWRlLWVuY3J5cHRpb24iOiAiQUVTMjU2In0sDQogICAgWyJzdGFydHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sDQoNCiAgICB7IngtYW16LWNyZWRlbnRpYWwiOiAiQUtJQUlPU0ZPRE5ON0VYQU1QTEUvMjAxNTEyMjkvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LA0KICAgIHsieC1hbXotYWxnb3JpdGhtIjogIkFXUzQtSE1BQy1TSEEyNTYifSwNCiAgICB7IngtYW16LWRhdGUiOiAiMjAxNTEyMjlUMDAwMDAwWiIgfQ0KICBdDQp9"))
		assert.NoError(t, mw.WriteField("X-Amz-Signature", "8afdbf4008c03f22c2cd3cdb72e4afbb1f6a588f3255ac628749a66d7f09699e"))

		part, err := mw.CreateFormFile("file", "hello.txt")
		assert.NoError(t, err)
		_, err = io.Copy(part, bytes.NewReader(file))
		assert.NoError(t, err)

		assert.NoError(t, mw.Close())

		req := httptest.NewRequest(http.MethodPost, "http://sigv4examplebucket.s3.amazonaws.com/", body)
		req.Header.Add("Content-Type", mw.FormDataContentType())

		v4 := newV4(provider, dummyNow(2015, time.December, 28, 0, 0, 0))

		_, err = v4.Verify(req, "")
		assert.That(t, errors.Is(err, ErrRequestNotYetValid))
	})
	t.Run("presigned (POST) form too large", func(t *testing.T) {
		body := bytes.NewBuffer(nil)

		mw := multipart.NewWriter(body)

		assert.NoError(t, mw.WriteField("key", "user/user1/${filename}"))
		assert.NoError(t, mw.WriteField("x-amz-meta-tag", strings.Repeat("x", maxPostPreDataLength)))
		assert.NoError(t, mw.WriteField("X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request"))
		assert.NoError(t, mw.WriteField("X-Amz-Algorithm", "AWS4-HMAC-SHA256"))
		assert.NoError(t, mw.WriteField("X-Amz-Date", "20151229T000000Z"))
		assert.NoError(t, mw.WriteField("Policy", "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLA0KICAiY29uZGl0aW9ucyI6IFsNCiAgICB7ImJ1Y2tldCI6ICJzaWd2NGV4YW1wbGVidWNrZXQifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8iXSwNCiAgICB7ImFjbCI6ICJwdWJsaWMtcmVhZCJ9LA0KICAgIHsic3VjY2Vzc19hY3Rpb25fcmVkaXJlY3QiOiAiaHR0cDovL3NpZ3Y0ZXhhbXBsZWJ1Y2tldC5zMy5hbWF6b25hd3MuY29tL3N1Y2Nlc3NmdWxfdXBsb2FkLmh0bWwifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sDQogICAgeyJ4LWFtei1tZXRhLXV1aWQiOiAiMTQzNjUxMjM2NTEyNzQifSwNCiAgICB7IngtYW16LXNlcnZlci1zaWRlLWVuY3J5cHRpb24iOiAiQUVTMjU2In0sDQogICAgWyJzdGFydHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sDQoNCiAgICB7IngtYW16LWNyZWRlbnRpYWwiOiAiQUtJQUlPU0ZPRE5ON0VYQU1QTEUvMjAxNTEyMjkvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LA0KICAgIHsieC1hbXotYWxnb3JpdGhtIjogIkFXUzQtSE1BQy1TSEEyNTYifSwNCiAgICB7IngtYW16LWRhdGUiOiAiMjAxNTEyMjlUMDAwMDAwWiIgfQ0KICBdDQp9"))
		assert.NoError(t, mw.WriteField("X-Amz-Signature", "8afdbf4008c03f22c2cd3cdb72e4afbb1f6a588f3255ac628749a66d7f09699e"))

		_, err := mw.CreateFormFile("file", "hello.txt")
		assert.NoError(t, err)

		assert.NoError(t, mw.Close())

		req := httptest.NewRequest(http.MethodPost, "http://sigv4examplebucket.s3.amazonaws.com/", body)
		req.Header.Add("Content-Type", mw.FormDataContentType())

		v4 := newV4(provider, dummyNow(2015, time.December, 29, 0, 0, 0))

		_, err = v4.Verify(req, "")
		assert.That(t, errors.Is(err, ErrMalformedPOSTRequest))
		assert.That(t, errors.Is(err, ErrMessageTooLarge))
	})
	// S3 accepts a presigned URL dated up to 15 minutes ahead of its clock, and refuses one dated 16
	// minutes ahead with AccessDenied.
	t.Run("presigned clock skew", func(t *testing.T) {
		// The URL is dated 2013-05-24 00:00:00 UTC.
		for _, tc := range []struct {
			now  func() time.Time
			want error
		}{
			{dummyNow(2013, time.May, 23, 23, 50, 0), nil},
			{dummyNow(2013, time.May, 23, 23, 45, 0), nil},
			{dummyNow(2013, time.May, 23, 23, 44, 0), ErrRequestNotYetValid},
		} {
			v4 := newV4(provider, tc.now)
			req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", nil)
			_, err := v4.Verify(req, "")
			if tc.want == nil {
				assert.NoError(t, err)
			} else {
				assert.That(t, errors.Is(err, tc.want))
			}
		}
	})
	// S3 doesn't check that a POST policy's date has passed. The verifier allows the same clock skew
	// as for other requests.
	t.Run("presigned (POST) clock skew", func(t *testing.T) {
		// The form is dated 2015-12-29 00:00:00 UTC.
		for _, tc := range []struct {
			now  func() time.Time
			want error
		}{
			{dummyNow(2015, time.December, 28, 23, 50, 0), nil},
			{dummyNow(2015, time.December, 28, 23, 44, 0), ErrRequestNotYetValid},
		} {
			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			for _, f := range [][2]string{
				{"key", "user/user1/${filename}"},
				{"X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20151229/us-east-1/s3/aws4_request"},
				{"X-Amz-Algorithm", "AWS4-HMAC-SHA256"},
				{"X-Amz-Date", "20151229T000000Z"},
				{"Policy", "eyAiZXhwaXJhdGlvbiI6ICIyMDE1LTEyLTMwVDEyOjAwOjAwLjAwMFoiLA0KICAiY29uZGl0aW9ucyI6IFsNCiAgICB7ImJ1Y2tldCI6ICJzaWd2NGV4YW1wbGVidWNrZXQifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRrZXkiLCAidXNlci91c2VyMS8iXSwNCiAgICB7ImFjbCI6ICJwdWJsaWMtcmVhZCJ9LA0KICAgIHsic3VjY2Vzc19hY3Rpb25fcmVkaXJlY3QiOiAiaHR0cDovL3NpZ3Y0ZXhhbXBsZWJ1Y2tldC5zMy5hbWF6b25hd3MuY29tL3N1Y2Nlc3NmdWxfdXBsb2FkLmh0bWwifSwNCiAgICBbInN0YXJ0cy13aXRoIiwgIiRDb250ZW50LVR5cGUiLCAiaW1hZ2UvIl0sDQogICAgeyJ4LWFtei1tZXRhLXV1aWQiOiAiMTQzNjUxMjM2NTEyNzQifSwNCiAgICB7IngtYW16LXNlcnZlci1zaWRlLWVuY3J5cHRpb24iOiAiQUVTMjU2In0sDQogICAgWyJzdGFydHMtd2l0aCIsICIkeC1hbXotbWV0YS10YWciLCAiIl0sDQoNCiAgICB7IngtYW16LWNyZWRlbnRpYWwiOiAiQUtJQUlPU0ZPRE5ON0VYQU1QTEUvMjAxNTEyMjkvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LA0KICAgIHsieC1hbXotYWxnb3JpdGhtIjogIkFXUzQtSE1BQy1TSEEyNTYifSwNCiAgICB7IngtYW16LWRhdGUiOiAiMjAxNTEyMjlUMDAwMDAwWiIgfQ0KICBdDQp9"},
				{"X-Amz-Signature", "8afdbf4008c03f22c2cd3cdb72e4afbb1f6a588f3255ac628749a66d7f09699e"},
			} {
				assert.NoError(t, mw.WriteField(f[0], f[1]))
			}
			_, err := mw.CreateFormFile("file", "hello.txt")
			assert.NoError(t, err)
			assert.NoError(t, mw.Close())

			v4 := newV4(provider, tc.now)
			req := httptest.NewRequest(http.MethodPost, "http://sigv4examplebucket.s3.amazonaws.com/", &body)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			_, err = v4.Verify(req, "")
			if tc.want == nil {
				assert.NoError(t, err)
			} else {
				assert.That(t, errors.Is(err, tc.want))
			}
		}
	})

	t.Run("signed header with empty value", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/", nil)
		req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-type;host;x-amz-date,Signature=0ed109d305d381a42dd12b1b04ccbb95b690b0d8571d07e6c55765a8044f1d15")
		req.Header.Add("Content-Type", "")
		req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
		req.Header.Add("x-amz-date", "20130524T000000Z")

		_, err := v4.Verify(req, "")
		assert.NoError(t, err)
	})

	t.Run("presigned with valid and correct X-Amz-Content-Sha256", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host%3Bx-amz-content-sha256&X-Amz-Signature=b5b92f39a5ff837795461644993ce486dd485b7622264c40f89b2a9b069ab5a0", strings.NewReader(putContent))
		req.Header.Add("X-Amz-Content-Sha256", putContentSHA256)

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)

		r, err := vr.Reader()
		assert.NoError(t, err)

		b, err := io.ReadAll(r)
		assert.NoError(t, err)
		assert.Equal(t, putContent, string(b))
	})

	t.Run("presigned with valid and incorrect X-Amz-Content-Sha256", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host%3Bx-amz-content-sha256&X-Amz-Signature=cb896aee36e464e8c158bcd4b93f3b3b0382182cdfefcc4de71a62f5063a3d39", strings.NewReader(putContent))
		req.Header.Add("X-Amz-Content-Sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)

		r, err := vr.Reader()
		assert.NoError(t, err)

		_, err = io.ReadAll(r)
		assert.That(t, errors.Is(err, ErrBadDigest))
	})

	t.Run("presigned with invalid X-Amz-Content-Sha256", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host%3Bx-amz-content-sha256&X-Amz-Signature=4dfbfe6ce6e0352f78514251486e2d2f4c0314f858bb8e5237efdcf40bc79aef", nil)
		req.Header.Add("X-Amz-Content-Sha256", "invalid-sha256")

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)

		reader, err := vr.Reader()
		assert.NoError(t, err)

		_, err = io.ReadAll(reader)
		assert.That(t, errors.Is(err, ErrInvalidPresignedXAmzContentSHA256))
	})

	t.Run("skip region verification", func(t *testing.T) {
		v4 := NewV4(provider, V4Config{
			Service:                testDefaultService,
			SkipRegionVerification: true,
		})
		v4.now = now

		req := httptest.NewRequest(http.MethodHead, "https://examplebucket.s3.amazonaws.com/", nil)
		req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/eu-west-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=20ef61ac2576e9b79369952b7b4eaeb685c28b6b63737912ffe706ccf423f90c")
		req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
		req.Header.Add("x-amz-date", "20130524T000000Z")

		_, err := v4.Verify(req)
		assert.NoError(t, err)
	})

	t.Run("issue 12", func(t *testing.T) {
		v4 := newV4(provider, dummyNow(2026, time.January, 15, 11, 14, 48))

		req := httptest.NewRequest(http.MethodPut, "https://s3.amazonaws.com/s3t/test.sh", nil)
		req.Header.Add("Content-Encoding", "aws-chunked")
		req.Header.Add("X-Amz-Content-SHA256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
		req.Header.Add("Content-Type", "application/x-sh")
		req.Header.Add("Expect", "100-continue")
		req.Header.Add("X-Amz-Trailer", "x-amz-checksum-crc64nvme")
		req.Header.Add("X-Amz-Decoded-Content-Length", "512")
		req.Header.Add("X-Amz-Date", "20260115T111448Z")
		req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260115/us-east-1/s3/aws4_request, SignedHeaders=content-encoding;content-type;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-sdk-checksum-algorithm;x-amz-trailer, Signature=caee208f75f4b22abf5f3103819876c1394cd3a8ca960a62424f145f1cc82565")
		req.Header.Add("Accept-Encoding", "identity")
		req.Header.Add("x-amz-sdk-checksum-algorithm", "CRC64NVME")
		req.Header.Add("User-Agent", "aws-cli/2.33.0 md/awscrt#0.29.1 ua/2.1 os/linux#6.1.0-34-amd64 md/arch#x86_64 lang/python#3.13.11 md/pyimpl#CPython m/b,Z,G,W,E,N cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off md/command#s3.cp")

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)

		assert.Equal(t, accessKeyID, vr.AuthData().accessKeyID)
	})

	t.Run("chunk smaller than 8 KiB", func(t *testing.T) {
		body := fmt.Sprintf("1fff\r\n%s\r\n2401\r\n%s\r\n0\r\nx-amz-checksum-crc32:s3SFCQ==\r\n\r\n", strings.Repeat("a", 8191), strings.Repeat("a", 9217))
		req := httptest.NewRequest(http.MethodPut, "https://amzn-s3-demo-bucket.s3.amazonaws.com/Key+", strings.NewReader(body))
		req.Header.Add("Content-Encoding", "aws-chunked")
		req.Header.Add("x-amz-decoded-content-length", "17408")
		req.Header.Add("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
		req.Header.Add("x-amz-trailer", "x-amz-checksum-crc32")
		req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature=8fdf2b7a7005b82789d2a9cec832705457298e8a6a908f8c85f17e44c707aa64")
		req.Header.Add("Content-Length", strconv.Itoa(len(body)))
		req.Header.Add("x-amz-date", "20130524T000000Z")

		vr, err := v4.Verify(req, "")
		assert.NoError(t, err)

		cr, err := NewTrailingChecksumRequest(AlgorithmCRC32)
		assert.NoError(t, err)

		r, err := vr.Reader(cr)
		assert.NoError(t, err)

		_, err = io.ReadAll(r)
		assert.That(t, errors.Is(err, ErrInvalidChunkSize))
	})

	t.Run("unsigned headers", func(t *testing.T) {
		for _, header := range []string{"x-amz-meta-foo", "Content-MD5"} {
			t.Run(header, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
				req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
				req.Header.Add("Range", "bytes=0-9")
				req.Header.Add("x-amz-content-sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
				req.Header.Add("x-amz-date", "20130524T000000Z")
				_, err := v4.Verify(req, "")
				assert.NoError(t, err)

				req.Header.Add(header, "1B2M2Y8AsgTpgAmY7PhCfg==") // added after signing
				_, err = v4.Verify(req, "")
				assert.That(t, errors.Is(err, ErrUnsignedHeader))
			})
		}
	})

	t.Run("presigned with malformed credential", func(t *testing.T) {
		for _, tc := range []struct{ name, credential string }{
			{"garbage", "garbage"},
			{"wrong date", "AKIAIOSFODNN7EXAMPLE%2F20130523%2Fus-east-1%2Fs3%2Faws4_request"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="+tc.credential+
					"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature="+testBogusSignatureV4, nil)
				_, err := v4.Verify(req, "")
				assert.That(t, errors.Is(err, ErrAuthorizationQueryParametersError))
			})
		}
	})

	t.Run("signed Transfer-Encoding", func(t *testing.T) {
		// Go's HTTP server moves Transfer-Encoding from Header to
		// TransferEncoding. The AWS CLI v1 signs it on aws-chunked
		// uploads with a checksum trailer.
		newRequest := func(transferEncoding []string) *http.Request {
			req := httptest.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test.txt", strings.NewReader(putContent))
			req.TransferEncoding = transferEncoding
			req.Header.Add("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;transfer-encoding;x-amz-content-sha256;x-amz-date,Signature=84be3bbea0e589bb34a0f4eff9a3f67adab8cf03e3b76927642ace564f9fb305")
			req.Header.Add("x-amz-content-sha256", putContentSHA256)
			req.Header.Add("x-amz-date", "20130524T000000Z")
			return req
		}
		t.Run("sent", func(t *testing.T) {
			vr, err := v4.Verify(newRequest([]string{"chunked"}), "")
			assert.NoError(t, err)

			r, err := vr.Reader()
			assert.NoError(t, err)

			b, err := io.ReadAll(r)
			assert.NoError(t, err)
			assert.Equal(t, putContent, string(b))
		})
		t.Run("not sent", func(t *testing.T) {
			_, err := v4.Verify(newRequest(nil), "")
			assert.That(t, errors.Is(err, ErrMissingSecurityHeader))
		})
	})
}

func TestCanonicalQuery(t *testing.T) {
	v := new(V4[struct{}])
	for _, tc := range []struct{ query, want string }{
		{"", ""},
		{"a=1&a=2", "a=1&a=2"},
		{"a=2&a=1", "a=1&a=2"},
		{"a=0&b=2&b=1", "a=0&b=1&b=2"},
		{"z=1&%C3%A9=2", "%C3%A9=2&z=1"},
		{"a=z&a=%C3%A9", "a=%C3%A9&a=z"},
		{"a-=1&a=2", "a=2&a-=1"},
		{"acl&prefix=a+b", "acl=&prefix=a%20b"},
	} {
		t.Run(tc.query, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://example.com/?"+tc.query, nil)
			query := r.URL.Query()
			got := v.canonicalRequestHash(r, query, []string{"host"}, unsignedPayload)
			want := sha256Hash([]byte("GET\n/\n" + tc.want + "\nhost:example.com\n\nhost\nUNSIGNED-PAYLOAD"))
			assert.Equal(t, want, got)
			// Sorting the values must not reorder the caller's query.
			assert.DeepEqual(t, r.URL.Query(), query)
		})
	}
}

func TestCanonicalHeaders(t *testing.T) {
	v := new(V4[struct{}])
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"repeated", []string{"first", "second"}, "first,second"},
		{"whitespace", []string{"  a  b  c  "}, "a b c"},
		{"tab", []string{"a\tb"}, "a b"},
		{"spaces and tabs", []string{"a \t\t b"}, "a b"},
		{"non-breaking space", []string{"a\u00a0b"}, "a\u00a0b"},
		{"surrounding whitespace", []string{"\t\u00a0foo\u00a0\t"}, "\u00a0foo\u00a0"},
		{"combined", []string{" a  b ", " c "}, "a b,c"},
		{"empty value", []string{"", "c"}, ",c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://example.com/", nil)
			for _, v := range tc.values {
				r.Header.Add("X-Amz-Meta-Test", v)
			}
			original := r.Header.Clone()
			got := v.canonicalRequestHash(r, nil, []string{"host", "x-amz-meta-test"}, unsignedPayload)
			want := sha256Hash([]byte("GET\n/\n\nhost:example.com\nx-amz-meta-test:" + tc.want + "\n\nhost;x-amz-meta-test\nUNSIGNED-PAYLOAD"))
			assert.Equal(t, want, got)
			assert.DeepEqual(t, original, r.Header)
		})
	}
}
