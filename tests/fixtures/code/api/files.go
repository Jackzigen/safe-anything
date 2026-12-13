package api

import (
	"net/http"
	"os"
	"path/filepath"
)

func download(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "/srv/files/"+r.URL.Query().Get("name"))
	data, _ := os.ReadFile(filepath.Join("/srv/files", r.FormValue("file")))
	os.Remove(r.PathValue("path"))
	_ = data
}

func safe(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join("/srv/files", filepath.Base(r.FormValue("file"))))
	http.ServeFile(w, r, "/srv/files/index.html")
	_ = data
}
