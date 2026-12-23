package jmsapi

// The list walker when the server clamps the requested page size.
//
// The 5.3.0 Agent audit endpoints declare page_max_limit = 100 while the
// walker asks for 1000 rows a page. A walker that stops on "fewer than
// requested" would read 100 rows and call it the whole collection; the
// server's own count says there are more, so it must continue from the rows
// actually returned.

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"net/http"
	"net/http/httptest"
)

func TestListAllCountedWalksAPageClampedEndpoint(t *testing.T) {
	const total, clamp = 250, 100
	all := make([]map[string]any, total)
	for i := range all {
		all[i] = map[string]any{"id": "id-" + strconv.Itoa(i), "n": i}
	}
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > clamp {
			limit = clamp
		}
		end := offset + limit
		if end > total {
			end = total
		}
		var page []map[string]any
		if offset < total {
			page = all[offset:end]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": total, "results": page})
	}))
	defer srv.Close()

	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	rows, serverTotal, err := c.ListAllCounted(context.Background(), "/clamped/", nil)
	if err != nil {
		t.Fatalf("ListAllCounted: %v", err)
	}
	if serverTotal != total {
		t.Errorf("serverTotal = %d, want %d", serverTotal, total)
	}
	if len(rows) != total {
		t.Fatalf("rows = %d, want all %d (a clamped page was mistaken for the end)", len(rows), total)
	}
	if got := rows[total-1]["id"]; got != "id-249" {
		t.Errorf("last row = %v, want id-249", got)
	}
	if requests != 3 {
		t.Errorf("requests = %d, want 3 pages of 100 (100+100+50)", requests)
	}
}

// An endpoint that ignores offset and keeps returning the first page must
// stop (the seen-key guard), not loop forever when the count says more.
func TestListAllCountedStopsOnAnEndpointThatIgnoresOffset(t *testing.T) {
	page := make([]map[string]any, 100)
	for i := range page {
		page[i] = map[string]any{"id": "id-" + strconv.Itoa(i)}
	}
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"count": 250, "results": page})
	}))
	defer srv.Close()

	c := New(Options{BaseURL: srv.URL, Token: "t", HTTPClient: srv.Client()})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rows, serverTotal, err := c.ListAllCounted(ctx, "/stuck/", nil)
	if err != nil {
		t.Fatalf("ListAllCounted: %v", err)
	}
	if len(rows) != 100 || serverTotal != 250 {
		t.Errorf("rows=%d total=%d, want 100/250 (stopped at the repeat)", len(rows), serverTotal)
	}
	if requests > 2 {
		t.Errorf("requests = %d, want at most 2 (second page detected the repeat)", requests)
	}
}
