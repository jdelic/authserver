# Build from the root of the repository: docker build -f .ci/Dockerfile .
FROM node:20-trixie-slim AS css
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY authserver/ authserver/
RUN npm run build:css


FROM python:3.13-slim-trixie AS build
WORKDIR /src
COPY setup.py requirements.txt README.rst MANIFEST.in ./
COPY --from=css /src/authserver/ authserver/
RUN python -m venv /usr/local/authserver && /usr/local/authserver/bin/pip install --no-cache-dir .
# the secret key is only needed to load the settings
RUN SECRET_KEY=unused DJANGO_SETTINGS_MODULE=authserver.settings \
    /usr/local/authserver/bin/django-admin collectstatic --noinput


FROM python:3.13-slim-trixie
RUN adduser --quiet --system --group --home /run/authserver authserver
COPY --from=build /usr/local/authserver/ /usr/local/authserver/
ENV PATH=/usr/local/authserver/bin:$PATH \
    DJANGO_SETTINGS_MODULE=authserver.settings \
    PYTHONUNBUFFERED=1
USER authserver
WORKDIR /run/authserver
EXPOSE 8080
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "2", "--control-socket", "/run/authserver/authserver.ctl", \
     "--config", "python:authserver.gunicorn_conf", "authserver.wsgi:application"]
