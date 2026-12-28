FROM python:3.11-alpine

WORKDIR /app

# The import log lives on a named volume, which takes this folder's owner.
RUN adduser -D -u 1000 shelver && mkdir /state && chown shelver /state

COPY shelver.py .

USER shelver

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5)" || exit 1

CMD ["python", "shelver.py"]
