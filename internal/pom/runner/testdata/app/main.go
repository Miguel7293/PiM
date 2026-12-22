// Command app is the disposable application of the tests with a real Docker
// engine. It only returns text that it was sent.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	mode := os.Args[1]
	switch mode {
	case "exit":
		return
	case "silent":
		time.Sleep(10 * time.Minute)
		return
	}
	http.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		var sent struct{ Text, Note string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&sent); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		answer := sent.Text
		if mode == "both" {
			answer += " " + sent.Note
		}
		if mode == "cut" && sent.Note != "" {
			// Promises more than it sends.
			w.Header().Set("Content-Length", "1000")
		}
		io.WriteString(w, strings.TrimSpace(answer))
	})
	_ = http.ListenAndServe(":3000", nil)
}
