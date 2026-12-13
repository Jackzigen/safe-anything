package api

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
)

func hello(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", r.URL.Query().Get("name"))
	io.WriteString(w, "<p>"+r.FormValue("comment")+"</p>")
	w.Write([]byte(r.FormValue("raw")))
}

func safe(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", html.EscapeString(r.URL.Query().Get("name")))
	fmt.Fprintf(os.Stderr, "name=%s\n", r.FormValue("name"))
	fmt.Fprintf(w, "<h1>Hello</h1>")
}
