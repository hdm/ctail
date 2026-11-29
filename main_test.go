package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestDownloadLogPagination(t *testing.T) {
	for _, tc := range []struct {
		name      string
		treeSize  int64
		tailCount int
		batchSize int64
	}{
		{"eight entries", 1100, 1011, 8},
		{"32 entries", 1100, 1011, 32},
		{"256 entries", 1100, 1011, 256},
		{"full batches", 1100, 1011, 1000},
		{"tail exceeds tree", 25, 100, 8},
		{"empty tree", 0, 100, 8},
		{"empty response", 1100, 1011, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldTailCount, oldFollow := optTailCount, optFollow
			tailCount, follow := tc.tailCount, false
			optTailCount, optFollow = &tailCount, &follow
			t.Cleanup(func() {
				optTailCount, optFollow = oldTailCount, oldFollow
			})

			startIdx := tc.treeSize - int64(tc.tailCount)
			if startIdx < 0 {
				startIdx = 0
			}
			nextIdx := startIdx
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ct/v1/get-sth":
					json.NewEncoder(w).Encode(CTHead{TreeSize: tc.treeSize})
				case "/ct/v1/get-entries":
					requests++
					start, startErr := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
					end, endErr := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
					expectedEnd := nextIdx + 999
					if expectedEnd >= tc.treeSize {
						expectedEnd = tc.treeSize - 1
					}
					if startErr != nil || endErr != nil || start != nextIdx || end != expectedEnd || (tc.batchSize == 0 && requests > 1) {
						t.Errorf("unexpected range %q; want start=%d&end=%d", r.URL.RawQuery, nextIdx, expectedEnd)
						http.Error(w, "unexpected range", http.StatusBadRequest)
						return
					}
					count := tc.batchSize
					if count > end-start+1 {
						count = end - start + 1
					}
					entries := CTEntries{Entries: make([]CTEntry, count)}
					for i := range entries.Entries {
						entries.Entries[i].LeafInput = []byte(fmt.Sprint(start + int64(i)))
					}
					nextIdx += count
					json.NewEncoder(w).Encode(entries)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			input := make(chan *CTEntry, tc.tailCount)
			wd.Add(1)
			downloadLog(server.URL, input)
			wd.Wait()
			close(input)

			expectedCount := tc.treeSize - startIdx
			if tc.batchSize == 0 {
				expectedCount = 0
				if requests != 1 {
					t.Errorf("got %d requests for empty response; want 1", requests)
				}
			}
			if int64(len(input)) != expectedCount {
				t.Fatalf("got %d entries; want %d", len(input), expectedCount)
			}
			index := startIdx
			for entry := range input {
				if string(entry.LeafInput) != fmt.Sprint(index) {
					t.Errorf("got entry %q; want index %d", entry.LeafInput, index)
				}
				index++
			}
		})
	}
}
