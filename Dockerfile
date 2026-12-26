# Alpine: about half the size of Debian slim, and far fewer known issues in the base system
FROM python:3.12-alpine
RUN apk upgrade --no-cache && apk add --no-cache git openssh-client tzdata
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore --upgrade pip setuptools \
 && pip install --no-cache-dir --root-user-action=ignore -r requirements.txt
COPY VERSION *.py ./
COPY templates ./templates
COPY static ./static
ENV PYTHONUNBUFFERED=1
EXPOSE 5000 8081
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/healthz')"
# One worker: settings and the login lockout live in this process. Threads handle concurrency.
CMD ["gunicorn", "-w", "1", "--threads", "8", "-b", "0.0.0.0:5000", "-b", "0.0.0.0:8081", "--access-logfile", "-", "app:app"]
