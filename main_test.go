package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// setLogOptions sets the flags downloadLog reads and restores them when the test ends.
func setLogOptions(t *testing.T, tailCount int, follow bool) {
	t.Helper()
	oldTailCount, oldFollow, oldPollTime := optTailCount, optFollow, optPollTime
	pollTime := 0
	optTailCount, optFollow, optPollTime = &tailCount, &follow, &pollTime
	t.Cleanup(func() {
		optTailCount, optFollow, optPollTime = oldTailCount, oldFollow, oldPollTime
	})
}

// writeEntries answers get-entries with count entries from start, each holding its index as leaf input.
func writeEntries(w http.ResponseWriter, start, count int64) {
	entries := CTEntries{Entries: make([]CTEntry, count)}
	for i := range entries.Entries {
		entries.Entries[i].LeafInput = []byte(fmt.Sprint(start + int64(i)))
	}
	json.NewEncoder(w).Encode(entries)
}

// collectLog runs downloadLog against logURL and returns the leaf input of every entry it emits.
func collectLog(logURL string) []string {
	input := make(chan *CTEntry)
	done := make(chan []string)
	go func() {
		var got []string
		for entry := range input {
			got = append(got, string(entry.LeafInput))
		}
		done <- got
	}()
	wd.Add(1)
	downloadLog(logURL, input)
	wd.Wait()
	close(input)
	return <-done
}

// checkEntries requires got to hold the entries from start up to but not including end, in order.
func checkEntries(t *testing.T, got []string, start, end int64) {
	t.Helper()
	if int64(len(got)) != end-start {
		t.Fatalf("got %d entries; want %d", len(got), end-start)
	}
	for i, leaf := range got {
		if want := fmt.Sprint(start + int64(i)); leaf != want {
			t.Errorf("got entry %q at position %d; want %q", leaf, i, want)
		}
	}
}

func TestDownloadLogPagination(t *testing.T) {
	for _, tc := range []struct {
		name      string
		treeSize  int64
		tailCount int
		batchSize int64 // most entries served per request
		ignoreEnd bool  // serve batchSize entries even past the requested end
		empty     int   // empty responses served before any entries
	}{
		{name: "eight entries", treeSize: 1100, tailCount: 1011, batchSize: 8},
		{name: "32 entries", treeSize: 1100, tailCount: 1011, batchSize: 32},
		{name: "256 entries", treeSize: 1100, tailCount: 1011, batchSize: 256},
		{name: "full batches", treeSize: 1100, tailCount: 1011, batchSize: 1000},
		{name: "tail exceeds tree", treeSize: 25, tailCount: 100, batchSize: 8},
		{name: "empty tree", treeSize: 0, tailCount: 100, batchSize: 8},
		{name: "entries past requested end", treeSize: 1100, tailCount: 1011, batchSize: 32, ignoreEnd: true},
		{name: "empty responses within retries", treeSize: 1100, tailCount: 1011, batchSize: 256, empty: MaxDownloadRetries},
		{name: "empty responses past retries", treeSize: 1100, tailCount: 1011, batchSize: 256, empty: MaxDownloadRetries + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setLogOptions(t, tc.tailCount, false)

			startIdx := max(tc.treeSize-int64(tc.tailCount), 0)
			nextIdx := startIdx
			requests, empty := 0, tc.empty
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ct/v1/get-sth":
					json.NewEncoder(w).Encode(CTHead{TreeSize: tc.treeSize})
				case "/ct/v1/get-entries":
					requests++
					start, startErr := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
					end, endErr := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
					expectedEnd := min(nextIdx+999, tc.treeSize-1)
					if startErr != nil || endErr != nil || start != nextIdx || end != expectedEnd {
						t.Errorf("unexpected range %q; want start=%d&end=%d", r.URL.RawQuery, nextIdx, expectedEnd)
						http.Error(w, "unexpected range", http.StatusBadRequest)
						return
					}
					if empty > 0 {
						empty--
						writeEntries(w, start, 0)
						return
					}
					count := tc.batchSize
					if !tc.ignoreEnd {
						count = min(count, end-start+1)
					}
					nextIdx += min(count, end-start+1)
					writeEntries(w, start, count)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			got := collectLog(server.URL)

			wantEnd := tc.treeSize
			if tc.empty > MaxDownloadRetries {
				wantEnd = startIdx
				if requests != MaxDownloadRetries+1 {
					t.Errorf("got %d requests; want %d", requests, MaxDownloadRetries+1)
				}
			}
			checkEntries(t, got, startIdx, wantEnd)
		})
	}
}

func TestDownloadLogFollowSmallerTreeHead(t *testing.T) {
	setLogOptions(t, 100, true)

	// get-sth fails once these are served, which ends the follow loop
	treeSizes := []int64{1100, 1050, 1120}
	sthCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ct/v1/get-sth":
			if sthCalls == len(treeSizes) {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(CTHead{TreeSize: treeSizes[sthCalls]})
			sthCalls++
		case "/ct/v1/get-entries":
			start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
			end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
			writeEntries(w, start, min(32, end-start+1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	checkEntries(t, collectLog(server.URL), 1000, 1120)
}
