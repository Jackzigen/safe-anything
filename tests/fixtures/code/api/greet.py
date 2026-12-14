from django.http import HttpResponse
from django.utils.html import escape
from flask import make_response


def hello(request):
    return HttpResponse("<h1>Hello, " + request.GET["name"] + "</h1>")


def comment(request):
    return HttpResponse(f"<p>{request.POST['comment']}</p>")


def flask_hello(request):
    return make_response("Hello, " + request.args["name"])


def safe(request):
    return HttpResponse("<h1>Hello, " + escape(request.GET["name"]) + "</h1>")


def plain(request):
    return HttpResponse("ok")


def flask_return(request):
    return f"<p>{request.args['q']}</p>"
