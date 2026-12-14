FROM node:latest
FROM python:3.12-slim AS build
FROM ubuntu
ENV DB_PASSWORD=supersecret123
ENV NODE_ENV=production
ADD https://get.acme.io/tool.tar.gz /opt/
RUN curl -fsSL https://get.acme.sh | sh
USER root
FROM build AS production
# RUN curl -fsSL https://get.acme.sh | sh
ADD --chown=app:app https://get.acme.io/tool.tar.gz /opt/
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://get.acme.io/ok.tar.gz /opt/
FROM localhost:5000/app
FROM registry.example.com:5000/team/base:1.0
ENV SMTP_PASS=mailrelay2024
USER root # for apt
ADD ["https://get.acme.io/tool.tar.gz", "/opt/"]
ADD ["vendor/tool.tar.gz", "/opt/"]
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d ["https://get.acme.io/ok.tar.gz", "/opt/"]
ADD ["vendor/local.tar.gz", "https://get.acme.io/mixed.tar.gz", "/opt/"]
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d ["vendor/local.tar.gz", "https://get.acme.io/ok-mixed.tar.gz", "/opt/"]
ADD ["vendor/local.tar.gz", "https://get.acme.io/destination.tar.gz"]
