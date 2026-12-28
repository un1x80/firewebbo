FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --root-user-action=ignore -r requirements.txt
COPY firewebbo firewebbo
COPY --chmod=755 docker/avvio docker/utente /usr/local/bin/
# Leggibile dall'utente del container anche se chi ha scaricato i file li tiene per sé
RUN chmod -R a+rX /app
# Un utente senza privilegi, padrone solo di /dati
RUN useradd --uid 10001 --no-create-home --home-dir /tmp firewebbo && install -d -m 700 -o firewebbo -g firewebbo /dati
USER firewebbo
ENV FIREWEBBO_DATI=/dati FIREWEBBO_CONTAINER=1 PYTHONDONTWRITEBYTECODE=1
VOLUME /dati
CMD ["avvio"]
