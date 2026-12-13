class Redirects {
    void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("next"));
    }

    String spring(HttpServletRequest request) {
        return "redirect:" + request.getParameter("to");
    }

    void home(HttpServletResponse response) throws IOException {
        response.sendRedirect("/home");
    }

    void same(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getContextPath() + "/home");
    }

    String fixed() {
        return "redirect:/home";
    }

    void field(HttpServletResponse response) throws IOException {
        response.sendRedirect(this.request.getParameter("next"));
    }

    String getter(RequestContext ctx) {
        return "redirect:" + ctx.getRequest().getParameter("to");
    }

    void logged(Logger log) {
        log.info("call response.sendRedirect(request.getParameter(\"next\")) here");
        // response.sendRedirect(request.getParameter("next"));
        String doc = """
            return "redirect:" + request.getParameter("to");
            """;
    }
}
