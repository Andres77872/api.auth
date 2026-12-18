#FROM andres77872/ubuntu_api:20.10-12.20
#FROM andres77872/ubuntu_base:23.04-80322
FROM python:3.12

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /nn

COPY requirements.txt requirements-assistant.txt /nn

# Layer A: every pinned dependency except magic_auth_client. It stays cached
# until a requirements file changes.
RUN grep -v 'magic_auth_client.git' requirements.txt > requirements.pypi.txt \
    && pip install -r requirements.pypi.txt \
    && rm requirements.pypi.txt

# Layer B: magic_auth_client from GitHub master. Docker cannot see branch changes
# inside RUN; this input puts the master revision in the cache key, so a new SDK
# commit reinstalls only this layer.
ADD https://github.com/Andres77872/magic_auth_client.git#master /tmp/magic_auth_client/
RUN pip install -r requirements.txt \
    && pip check \
    && rm -rf /tmp/magic_auth_client

COPY src /nn/src
COPY docs/USAGE /nn/docs/USAGE
COPY docs/RUNBOOKS /nn/docs/RUNBOOKS
COPY docs/llms.txt /nn/docs/llms.txt
COPY scripts /nn/scripts
COPY schemas /nn/schemas

EXPOSE 8000

# Liveness only — confirms the API process answers. /system/ping is public and
# touches no DB, Redis, or provider, so a component outage does not kill the
# container (/system/health needs an access token and would always 401 here).
# The User-Agent header is required: the request-validation middleware rejects
# any request without one with 422.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request,sys; req=urllib.request.Request('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/system/ping',headers={'User-Agent':'docker-healthcheck'}); sys.exit(0 if urllib.request.urlopen(req,timeout=4).status==200 else 1)"

# Runs both the API server and the email outbox worker (scripts/docker-entrypoint.sh).
# Overridable for one-off runs, e.g. `docker run <img> python -m pytest`.
CMD ["bash", "scripts/docker-entrypoint.sh"]
