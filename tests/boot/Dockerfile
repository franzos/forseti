# The runtime stage of the main Dockerfile around binaries built outside it.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq5 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 forseti \
    && install -d -o forseti -g forseti /app/data
WORKDIR /app
COPY forseti forseti-config /usr/local/bin/
USER forseti
EXPOSE 3000
ENTRYPOINT ["forseti"]
