package diagnostic

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequesterBoundsReadsAndRetainsHTTPOutcomes(t *testing.T) {
	var requests atomic.Int32
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected credentials")
		}
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(302)
		case "/denied":
			w.WriteHeader(403)
		case "/download":
			fmt.Fprint(w, strings.Repeat("x", 32768))
		case "/compressed":
			w.Header().Set("Content-Encoding", "gzip")
			fmt.Fprint(w, "invalid")
		default:
			fmt.Fprint(w, strings.Repeat("x", 32768))
		}
	}))
	defer site.Close()
	roots := x509.NewCertPool()
	roots.AddCert(site.Certificate())
	r := Requester{Roots: roots}
	for _, item := range []struct{ path, outcome string }{{"/redirect", "redirect-not-followed"}, {"/denied", "restricted"}, {"/large", "accepted"}} {
		before := requests.Load()
		result := r.Fetch(context.Background(), site.URL+item.path+"?secret=fixture", 8192, false)
		if result.HTTPOutcome != item.outcome || result.PayloadBytes > 8192 || result.FirstResponseMS == nil || requests.Load() != before+1 {
			t.Fatalf("%+v", result)
		}
		data, _ := json.Marshal(result)
		if strings.Contains(string(data), "secret") || strings.Contains(string(data), "fixture") {
			t.Fatal("raw request data escaped")
		}
	}
	good := r.Fetch(context.Background(), site.URL+"/download", 32768, true)
	if !good.Passed(true) || good.PayloadBytes != 32768 || good.TransferMS == nil {
		t.Fatalf("%+v", good)
	}
	for _, path := range []string{"/compressed", "/download"} {
		bad := r.Fetch(context.Background(), site.URL+path, 65536, true)
		if bad.Passed(true) || (bad.Issue != "invalid-download" && bad.Issue != "short-payload") {
			t.Fatalf("%+v", bad)
		}
	}
}

func TestRequesterCancellationAndDownloadStallAreFailures(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer site.Close()
	roots := x509.NewCertPool()
	roots.AddCert(site.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sample := (Requester{Roots: roots}).Fetch(ctx, site.URL, 8192, false); sample.Passed(false) || sample.Issue != "canceled" {
		t.Fatalf("%+v", sample)
	}
	sample := (Requester{Roots: roots}).Fetch(context.Background(), site.URL, 1000, true)
	if sample.Passed(true) || sample.Issue != "stalled" {
		t.Fatalf("%+v", sample)
	}
}
