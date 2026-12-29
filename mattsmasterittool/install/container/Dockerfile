# Matt's Master IT Tool (MMIT) — application image. Runs as the non-root user mmit; data lives in the /data volume (nginx runs as a separate service; see docker-compose.yml)
FROM python:3.12-slim
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="Matt's Master IT Tool" \
      org.opencontainers.image.authors="Matt (firehuge)"
RUN apt-get update && apt-get install -y --no-install-recommends \
      snmp nmap openssl sqlite3 curl unzip poppler-utils sshpass ansible-core \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /opt/mmit --shell /usr/sbin/nologin mmit
WORKDIR /opt/mmit
COPY install/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt ldap3
COPY app app
COPY agent agent
COPY ansible ansible
COPY VERSION /opt/mmit/VERSION
COPY install/LEGAL_NOTICE.txt /install/LEGAL_NOTICE.txt
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /opt/mmit/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /install/
COPY install/container/accept-and-run.sh /accept-and-run.sh
COPY install/container/start-mmit.py /start-mmit.py
RUN chmod +x /accept-and-run.sh && mkdir -p /data && chown mmit:mmit /data
# start-mmit.py trusts forwarded headers only from MMIT_FORWARDED_ALLOW_IPS (default 127.0.0.1).
ENV MMIT_PORT=8080 ITOPS_DB=/data/itops.db MMIT_CONTAINER=1 ITOPS_SYSLOG_BIND=0.0.0.0 ITOPS_FLOW_BIND=0.0.0.0 PYTHONUNBUFFERED=1
# To mount a host directory instead of a named volume on SELinux, add :z (or :ro,z for read-only).
VOLUME /data
USER mmit
EXPOSE 8080 5514/udp 5514/tcp 6514/tcp 2055/udp 6343/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD curl -fsS -o /dev/null "http://127.0.0.1:${MMIT_PORT:-8080}/login" || exit 1
# Requires MMIT_ACCEPT_LICENSE=yes on first start (records /data/license_accepted.txt). Apache-2.0 §§ 7–8.
CMD ["/accept-and-run.sh","sh","-c","[ -s /data/cac_proxy_key ] || (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /data/cac_proxy_key); exec python /start-mmit.py 0.0.0.0"]
