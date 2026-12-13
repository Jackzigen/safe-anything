package api

import "net/http"

func login(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

func back(w http.ResponseWriter, req *http.Request) {
	http.Redirect(w, req, req.FormValue("to"), http.StatusSeeOther)
}

func ginLogin(c *gin.Context) {
	c.Redirect(http.StatusFound, c.Query("next"))
}

func home(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/", http.StatusFound)
}

func same(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Path, http.StatusFound)
}

func ginHome(c *gin.Context) {
	c.Redirect(http.StatusFound, "/")
}

func (h *handler) fieldWriter(r *http.Request) {
	http.Redirect(h.writer, r, h.req.URL.Query().Get("next"), http.StatusFound)
}

func (h *handler) fieldHome() {
	http.Redirect(h.writer, h.req, "/", http.StatusFound)
}
