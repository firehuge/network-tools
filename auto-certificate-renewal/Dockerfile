FROM docker.io/library/python:3.12-slim
ARG BUILD_DATE=dev
ARG GIT_SHA=dev
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ACR_BUILD_DATE=${BUILD_DATE} ACR_GIT_SHA=${GIT_SHA} ACR_DATA_DIR=/data ACR_INSTALL_KIND=container
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m acr && mkdir /data && chown acr /data
COPY app ./app
USER acr
EXPOSE 8443
VOLUME ["/data"]
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request,ssl,os;urllib.request.urlopen(('https' if os.environ.get('ACR_TLS_CERT') else 'http')+'://127.0.0.1:8443/healthz',context=ssl._create_unverified_context())" || exit 1
CMD ["python", "-m", "app.main"]
