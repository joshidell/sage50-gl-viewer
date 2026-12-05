FROM python:3.12-alpine
RUN adduser -D -u 10001 sagegl
WORKDIR /app
COPY app/ /app/
USER sagegl
EXPOSE 30400 30401
HEALTHCHECK --interval=60s --timeout=8s --start-period=20s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:30400/health', timeout=5)"
CMD ["python3", "server.py"]
