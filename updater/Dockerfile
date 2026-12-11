# © Sebastian Hansen 2026
# CertManager-Updater: führt ausschließlich ./cm.sh aus (Update, Backup, Wiederherstellung),
# beauftragt über Dateien im Daten-Volume. Nur dieser Container erhält den Docker-Socket.
FROM docker:29-cli

RUN apk add --no-cache bash git jq openssh-client coreutils findutils tar gzip util-linux tzdata \
 && git config --system --add safe.directory '*'

ENV TZ=Europe/Berlin
ENTRYPOINT []
CMD ["bash", "./cm.sh", "daemon"]
