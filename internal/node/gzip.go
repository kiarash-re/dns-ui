package node

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

// gzipMinBytes is the minimum payload size (1 KB) to compress on the panel<->node API.
const gzipMinBytes = 1024

// gzipCapHeader advertises server-side gzip request/response support for backward-compatible
// negotiation with older nodes that do not understand Content-Encoding: gzip requests.
const gzipCapHeader = "X-DNS-UI-Gzip"

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

var gzipReaderPool = sync.Pool{}

type pooledGzipReadCloser struct {
	gr   *gzip.Reader
	orig io.Closer
}

func (p *pooledGzipReadCloser) Read(b []byte) (int, error) {
	return p.gr.Read(b)
}

func (p *pooledGzipReadCloser) Close() error {
	err1 := p.gr.Close()
	gzipReaderPool.Put(p.gr)
	var err2 error
	if p.orig != nil {
		err2 = p.orig.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func newPooledGzipReader(r io.ReadCloser) (io.ReadCloser, error) {
	var gr *gzip.Reader
	if v := gzipReaderPool.Get(); v != nil {
		gr = v.(*gzip.Reader)
		if err := gr.Reset(r); err != nil {
			gzipReaderPool.Put(gr)
			return nil, err
		}
	} else {
		var err error
		gr, err = gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
	}
	return &pooledGzipReadCloser{gr: gr, orig: r}, nil
}

func compressGzip(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzipWriterPool.Get().(*gzip.Writer)
	gw.Reset(&buf)
	defer func() {
		gw.Reset(io.Discard)
		gzipWriterPool.Put(gw)
	}()
	if _, err := gw.Write(data); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func acceptsGzip(r *http.Request) bool {
	for _, h := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(h, ",") {
			enc := strings.TrimSpace(part)
			if semi := strings.IndexByte(enc, ';'); semi >= 0 {
				if strings.Contains(strings.ToLower(enc[semi+1:]), "q=0") &&
					!strings.Contains(strings.ToLower(enc[semi+1:]), "q=0.") {
					continue
				}
				enc = strings.TrimSpace(enc[:semi])
			}
			if strings.EqualFold(enc, "gzip") {
				return true
			}
		}
	}
	return false
}

func isGzipEncoded(h http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get("Content-Encoding")), "gzip")
}

// gzipMiddleware transparently decompresses gzip request bodies and compresses responses
// >= gzipMinBytes (1 KB) with gzip.BestSpeed when the caller sends Accept-Encoding: gzip.
// Requests from older panels without gzip headers pass through untouched.
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(gzipCapHeader, "1")

		if isGzipEncoded(r.Header) && r.Body != nil {
			gr, err := newPooledGzipReader(r.Body)
			if err != nil {
				http.Error(w, "invalid gzip body", http.StatusBadRequest)
				return
			}
			defer gr.Close()
			r.Body = gr
			r.Header.Del("Content-Encoding")
			r.ContentLength = -1
		}

		if !acceptsGzip(r) || r.URL.Path == "/v1/map" || (r.URL.Path == "/v1/diag/echo" && r.URL.Query().Get("compress") == "0") {
			next.ServeHTTP(w, r)
			return
		}

		gw := &thresholdGzipWriter{
			ResponseWriter: w,
			status:         http.StatusOK,
		}
		defer gw.Close()
		next.ServeHTTP(gw, r)
	})
}

type thresholdGzipWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	decided     bool
	useGzip     bool
	buf         bytes.Buffer
	gz          *gzip.Writer
}

func (w *thresholdGzipWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified {
		w.decided = true
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *thresholdGzipWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	if w.decided {
		if w.useGzip {
			return w.gz.Write(p)
		}
		return w.ResponseWriter.Write(p)
	}
	if w.buf.Len()+len(p) < gzipMinBytes {
		return w.buf.Write(p)
	}
	// Crossed threshold: switch to pooled gzip streaming.
	w.decided = true
	if w.Header().Get("Content-Encoding") != "" {
		w.ResponseWriter.WriteHeader(w.status)
		if w.buf.Len() > 0 {
			if _, err := w.ResponseWriter.Write(w.buf.Bytes()); err != nil {
				return 0, err
			}
			w.buf.Reset()
		}
		return w.ResponseWriter.Write(p)
	}
	w.useGzip = true
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Add("Vary", "Accept-Encoding")
	w.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(w.status)
	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz
	if w.buf.Len() > 0 {
		if _, err := gz.Write(w.buf.Bytes()); err != nil {
			return 0, err
		}
		w.buf.Reset()
	}
	return gz.Write(p)
}

func (w *thresholdGzipWriter) Close() {
	if w.useGzip && w.gz != nil {
		_ = w.gz.Close()
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
		return
	}
	if !w.decided {
		w.decided = true
		if w.wroteHeader {
			w.ResponseWriter.WriteHeader(w.status)
		}
		if w.buf.Len() > 0 {
			_, _ = w.ResponseWriter.Write(w.buf.Bytes())
			w.buf.Reset()
		}
	}
}
