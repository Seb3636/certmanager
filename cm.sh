#!/usr/bin/env bash
# © Sebastian Hansen 2026
# CertManager – Update, Backup und Wiederherstellung
#
#   ./cm.sh status                 Version, Container, Update verfügbar?
#   ./cm.sh check                  Neue Version im Repository suchen
#   ./cm.sh backup [Notiz]         Komplettes Backup (Image, Daten-Volume, .env, Compose-Datei)
#   ./cm.sh list                   Backups anzeigen
#   ./cm.sh restore <Backup>       Backup einspielen (vorher automatisches Sicherheits-Backup)
#   ./cm.sh update [--force]       Backup → git pull → Build → Neustart → Kontrolle, bei Fehler automatisch zurück
#   ./cm.sh delete <Backup>        Backup löschen
#   ./cm.sh setup-key              SSH-Deploy-Key für den Updater-Container erzeugen
#   ./cm.sh daemon                 Auftragsschleife des Updater-Containers (Aufträge aus der Web-Oberfläche)
#
# Einstellungen (Umgebung oder .env):
#   CM_BACKUP_DIR    Ablage der Backups           (Standard: ./backups)
#   CM_BACKUP_KEEP   Anzahl aufbewahrter Backups  (Standard: 5, 0 = unbegrenzt)
#   CM_BACKUP_IMAGE  Docker-Image mitsichern      (Standard: true)
#
# Alles steht in Funktionen und wird erst in der letzten Zeile ausgeführt: bash liest das Skript damit
# vollständig ein, bevor es läuft – ein git pull, der diese Datei ersetzt, stört den laufenden Vorgang nicht.

CM_SCRIPT_VERSION=1
SERVICE=certmanager
NAME_RE='^cm-[0-9]{8}-[0-9]{6}(-[A-Za-z0-9._-]+)?\.tar$'

# ------------------------------------------------------------------ Grundlagen

init() {
  set -Eeuo pipefail
  umask 022  # nicht strenger: git legt mit dieser Maske Dateien an, die per COPY ins Image gehen (Benutzer certmanager muss sie lesen)
  DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
  cd "$DIR"
  export PWD="$DIR"   # docker-compose.yml bindet ${PWD} in den Updater ein
  BACKUP_DIR="$(conf CM_BACKUP_DIR "$DIR/backups")"
  KEEP="$(conf CM_BACKUP_KEEP 5)"
  WITH_IMAGE="$(conf CM_BACKUP_IMAGE true)"
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"  # Backups enthalten Schlüssel und Zugangsdaten
  STOPPED_BY_US=0
  LOGFILE="${LOGFILE:-}"
  if [ -f "$DIR/.updater/ssh/id_ed25519" ]; then
    chmod 600 "$DIR/.updater/ssh/id_ed25519" 2>/dev/null || true
    export GIT_SSH_COMMAND="ssh -i $DIR/.updater/ssh/id_ed25519 -o IdentitiesOnly=yes -o UserKnownHostsFile=$DIR/.updater/ssh/known_hosts -o StrictHostKeyChecking=accept-new"
  fi
  trap on_exit EXIT
}

# Wert aus der Umgebung, sonst aus .env (ohne .env auszuführen), sonst Standard
conf() {
  local key="$1" def="$2" val="${!1:-}"
  if [ -z "$val" ] && [ -f "$DIR/.env" ]; then
    val="$(grep -E "^${key}=" "$DIR/.env" | tail -n1 | cut -d= -f2- | sed -e 's/^["'\'']//' -e 's/["'\'']$//')" || true
  fi
  printf '%s' "${val:-$def}"
}

log() { local line; line="[$(date '+%Y-%m-%d %H:%M:%S')] $*"; echo "$line"; [ -n "$LOGFILE" ] && echo "$line" >> "$LOGFILE"; return 0; }
die() { log "FEHLER: $*"; exit 1; }

on_exit() {
  local rc=$?
  # Wurde der Container für ein Backup angehalten und ist der Vorgang abgebrochen: wieder starten
  if [ "${STOPPED_BY_US:-0}" = 1 ]; then
    log "Container wird nach Abbruch wieder gestartet"
    compose start "$SERVICE" >/dev/null 2>&1 || true
  fi
  [ -n "${WORK:-}" ] && rm -rf "$WORK"
  return $rc
}

compose() {
  CM_GIT_COMMIT="$(git -C "$DIR" rev-parse --short HEAD 2>/dev/null || echo unbekannt)" \
    docker compose --project-directory "$DIR" -f "$DIR/docker-compose.yml" "$@"
}

image_name() { compose config --images "$SERVICE" 2>/dev/null | head -n1 || echo "certmanager:latest"; }
project_name() { compose config 2>/dev/null | sed -n 's/^name: *//p' | head -n1; }
data_volume() {
  local p; p="$(project_name)"
  [ -n "$p" ] || die "docker compose config liefert keinen Projektnamen (.env vorhanden? docker compose config)"
  echo "${p}_certmanager-data"
}
container_id() { compose ps -a -q "$SERVICE" 2>/dev/null | head -n1; }
is_running() { [ -n "$(compose ps -q --status running "$SERVICE" 2>/dev/null)" ]; }
short() { git rev-parse --short "$1" 2>/dev/null || echo "$1"; }

lock() {
  exec 9>"$BACKUP_DIR/.lock"
  flock -n 9 || die "Es läuft bereits eine Aktion (Update/Backup/Wiederherstellung)"
}

# Root im Updater-Container: geänderte Dateien wieder dem Besitzer des Projektordners geben
fix_owner() {
  [ "$(id -u)" = 0 ] || return 0
  local owner; owner="$(stat -c '%u:%g' "$DIR")"
  [ "$owner" = "0:0" ] || chown -R "$owner" "$DIR" 2>/dev/null || true
}

# Hilfscontainer auf Basis des CertManager-Images (bringt tar/sh mit, kein weiteres Image nötig)
with_volume() {  # with_volume <Image> <Host-Ordner> <Befehl …>
  local img="$1" dir="$2"; shift 2
  docker run --rm --user 0 --entrypoint sh -v "$(data_volume):/data" -v "$dir:/b" "$img" -c "$*"
}

wait_healthy() {  # Gesundheitsprüfung über /healthz im Container
  local secs="${1:-180}" i
  local cid; cid="$(container_id)"
  [ -n "$cid" ] || return 1
  for ((i = 0; i < secs; i += 3)); do
    if docker exec "$cid" python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)" >/dev/null 2>&1; then
      return 0
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null)" != "true" ] && [ "$i" -gt 15 ]; then
      return 1
    fi
    sleep 3
  done
  return 1
}

check_space() {
  local free_mb; free_mb=$(( $(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}') / 1024 ))
  log "Freier Speicher für Backups: ${free_mb} MB"
  [ "$free_mb" -ge 500 ] || die "Zu wenig freier Speicher in $BACKUP_DIR (${free_mb} MB, mindestens 500 MB nötig)"
}

# ------------------------------------------------------------------ Backup

backup() {  # backup <Notiz> [keep-stopped]
  local note="${1:-manuell}" keep_stopped="${2:-}"
  local stamp commit name img
  check_space
  stamp="$(date +%Y%m%d-%H%M%S)"
  commit="$(short HEAD)"
  name="cm-$stamp-$commit"
  img="$(image_name)"
  docker image inspect "$img" >/dev/null 2>&1 \
    || die "Image $img fehlt – ist der CertManager installiert? (docker compose up -d --build)"
  docker volume inspect "$(data_volume)" >/dev/null 2>&1 || die "Daten-Volume $(data_volume) fehlt"
  WORK="$BACKUP_DIR/.work-$name"
  mkdir -p "$WORK/$name"
  log "Backup $name ($note)"

  [ -f "$DIR/.env" ] && cp -p "$DIR/.env" "$WORK/$name/env"
  cp -p "$DIR/docker-compose.yml" "$WORK/$name/docker-compose.yml"

  local has_image=false image_id=""
  image_id="$(docker image inspect -f '{{.Id}}' "$img")"
  if [ "$WITH_IMAGE" = true ]; then
    log "Sichere Image $img …"
    docker save "$img" | gzip -1 > "$WORK/$name/image.tar.gz"
    has_image=true
  fi

  # Daten nur bei angehaltenem Container sichern (SQLite + Zertifikate konsistent)
  if is_running; then
    log "Container wird für die Datensicherung kurz angehalten"
    STOPPED_BY_US=1
    compose stop "$SERVICE" >/dev/null 2>&1
  fi
  log "Sichere Daten-Volume $(data_volume) …"
  with_volume "$img" "$WORK/$name" "tar czf /b/data.tar.gz --numeric-owner -C /data --exclude=./updater ."
  if [ "$STOPPED_BY_US" = 1 ] && [ "$keep_stopped" != "keep-stopped" ]; then
    compose start "$SERVICE" >/dev/null 2>&1
    STOPPED_BY_US=0
    log "Container läuft wieder"
  fi

  cat > "$WORK/$name/manifest.json" <<EOF
{"name": "$name", "created": "$(date -Iseconds)", "note": "$(printf '%s' "$note" | tr -d '"\\\n\r' | cut -c1-200)",
 "commit": "$(git rev-parse HEAD 2>/dev/null || echo unbekannt)", "branch": "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo -)",
 "image": "$img", "image_id": "$image_id", "has_image": $has_image, "volume": "$(data_volume)", "script_version": $CM_SCRIPT_VERSION}
EOF
  tar cf "$BACKUP_DIR/$name.tar.part" -C "$WORK" "$name"
  mv "$BACKUP_DIR/$name.tar.part" "$BACKUP_DIR/$name.tar"
  chmod 600 "$BACKUP_DIR/$name.tar"
  rm -rf "$WORK"; WORK=""
  fix_owner
  log "Backup fertig: $BACKUP_DIR/$name.tar ($(du -h "$BACKUP_DIR/$name.tar" | cut -f1))"
  prune "$name"
  LAST_BACKUP="$name"
}

prune() {  # ältere Backups über CM_BACKUP_KEEP hinaus löschen (nie das gerade erstellte)
  local keep_name="$1" n=0 f
  [ "$KEEP" -gt 0 ] 2>/dev/null || return 0
  while read -r f; do
    n=$((n + 1))
    if [ "$n" -gt "$KEEP" ] && [ "$(basename "$f" .tar)" != "$keep_name" ]; then
      log "Altes Backup gelöscht: $(basename "$f")"
      rm -f "$f"
    fi
  done < <(sorted_backups)
}

backup_file() {  # Name prüfen und Pfad liefern
  local n="${1:-}"
  n="$(basename "$n")"
  [[ "$n" == *.tar ]] || n="$n.tar"
  [[ "$n" =~ $NAME_RE ]] || die "Ungültiger Backup-Name: $n"
  [ -f "$BACKUP_DIR/$n" ] || die "Backup nicht gefunden: $n"
  echo "$BACKUP_DIR/$n"
}

sorted_backups() {  # neueste zuerst; Namen sind per Regex frei von Leerzeichen
  find "$BACKUP_DIR" -maxdepth 1 -name 'cm-*.tar' -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2-
}

list() {
  local f
  printf '%-36s %8s  %-5s  %s\n' "BACKUP" "GRÖSSE" "IMAGE" "NOTIZ"
  while IFS= read -r f; do
    local m; m="$(tar xOf "$f" --wildcards '*/manifest.json' 2>/dev/null || echo '{}')"
    printf '%-36s %8s  %-5s  %s\n' "$(basename "$f" .tar)" "$(du -h "$f" | cut -f1)" \
      "$(echo "$m" | grep -o '"has_image": *[a-z]*' | grep -q true && echo ja || echo nein)" \
      "$(echo "$m" | sed -n 's/.*"note": *"\([^"]*\)".*/\1/p')"
  done < <(sorted_backups)
}

delete() {
  local f; f="$(backup_file "$1")"
  rm -f "$f"
  log "Backup gelöscht: $(basename "$f")"
}

# ------------------------------------------------------------------ Wiederherstellung

restore() {  # restore <Backup> [no-safety]
  local f name img commit
  f="$(backup_file "$1")"
  name="$(basename "$f" .tar)"
  if [ "${2:-}" != "no-safety" ]; then
    backup "vor Wiederherstellung von $name"
  fi
  log "Wiederherstellung von $name"
  WORK="$BACKUP_DIR/.work-restore-$name"
  rm -rf "$WORK"; mkdir -p "$WORK"
  tar xf "$f" -C "$WORK"
  local src="$WORK/$name"
  [ -f "$src/data.tar.gz" ] || die "Backup unvollständig (data.tar.gz fehlt)"
  img="$(image_name)"

  # 1. Code-Stand: Repository auf den Commit des Backups (nur bei sauberem Arbeitsverzeichnis)
  commit="$(sed -n 's/.*"commit": *"\([0-9a-f]\{7,40\}\)".*/\1/p' "$src/manifest.json" | head -n1)"
  if [ -n "$commit" ] && git cat-file -e "$commit^{commit}" 2>/dev/null; then
    if [ -z "$(git status --porcelain --untracked-files=no)" ]; then
      if [ "$(git rev-parse HEAD)" != "$(git rev-parse "$commit")" ]; then
        git reset -q --hard "$commit"
        fix_owner
        log "Repository auf Stand $(short "$commit") zurückgesetzt (neuere Version per Update wieder installierbar)"
      fi
    else
      log "Hinweis: lokale Änderungen im Repository – Code-Stand bleibt unverändert"
    fi
  fi

  # 2. Image
  if [ -f "$src/image.tar.gz" ]; then
    log "Lade Image aus dem Backup …"
    gunzip -c "$src/image.tar.gz" | docker load >/dev/null
  else
    log "Backup enthält kein Image – baue aus dem aktuellen Code-Stand"
    compose build --build-arg "CM_GIT_COMMIT=$(short HEAD)" "$SERVICE"
  fi

  # 3. Daten
  compose stop "$SERVICE" >/dev/null 2>&1 || true
  log "Spiele Daten-Volume $(data_volume) ein …"
  docker volume create "$(data_volume)" >/dev/null
  with_volume "$img" "$src" "find /data -mindepth 1 -maxdepth 1 ! -name updater -exec rm -rf {} + && tar xzf /b/data.tar.gz --numeric-owner -C /data"

  # 4. Konfiguration: .env gehört zu den Daten (CM_SECRET_KEY entschlüsselt die Zugangsdaten)
  if [ -f "$src/env" ] && ! cmp -s "$src/env" "$DIR/.env" 2>/dev/null; then
    [ -f "$DIR/.env" ] && cp -p "$DIR/.env" "$DIR/.env.vor-wiederherstellung-$(date +%Y%m%d-%H%M%S)"
    cp -p "$src/env" "$DIR/.env"
    log ".env aus dem Backup übernommen (bisherige Datei als .env.vor-wiederherstellung-* aufbewahrt)"
  fi
  fix_owner

  # 5. Start und Kontrolle
  compose up -d --no-build --no-deps "$SERVICE" >/dev/null
  STOPPED_BY_US=0
  if wait_healthy 180; then
    log "Wiederherstellung erfolgreich – CertManager läuft"
  else
    die "CertManager startet nach der Wiederherstellung nicht (docker compose logs $SERVICE)"
  fi
  rm -rf "$WORK"; WORK=""
}

# ------------------------------------------------------------------ Update

fetch() {
  git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1 \
    || die "Der Branch $(git rev-parse --abbrev-ref HEAD) hat keinen Upstream (git branch -u origin/main)"
  git fetch -q 2>&1 || die "git fetch fehlgeschlagen – Zugang zum Repository prüfen (./cm.sh setup-key, siehe Hilfe › System & Updates)"
  fix_owner
}

check() {
  fetch
  local behind ahead
  behind="$(git rev-list --count 'HEAD..@{u}')"
  ahead="$(git rev-list --count '@{u}..HEAD')"
  log "Installiert: $(short HEAD) · Repository: $(short '@{u}') · $behind neue Commit(s)"
  [ "$ahead" -gt 0 ] && log "Hinweis: $ahead lokale Commit(s), die nicht im Repository sind"
  git log --format='  %h %cs %s' 'HEAD..@{u}' | head -n 30
  return 0
}

update() {
  local force="${1:-}" old new
  fetch
  old="$(git rev-parse HEAD)"
  new="$(git rev-parse '@{u}')"
  if [ "$old" = "$new" ] && [ "$force" != "--force" ]; then
    log "Bereits aktuell ($(short HEAD))"
    return 0
  fi
  [ -z "$(git status --porcelain --untracked-files=no)" ] \
    || die "Lokale Änderungen im Repository – Update abgebrochen (git status)"
  git merge-base --is-ancestor "$old" "$new" \
    || die "Lokaler Stand ist nicht im Repository enthalten (eigene Commits?) – Update abgebrochen"
  log "Update $(short "$old") → $(short "$new")"
  git log --format='  %h %s' "$old..$new" | head -n 30

  # 1. Komplettes Backup (Image, Daten, .env)
  backup "vor Update auf $(short "$new")"
  local bk="$LAST_BACKUP" img; img="$(image_name)"
  docker image inspect "$img" >/dev/null 2>&1 && docker tag "$img" "${img%:*}:rollback"

  # 2. Code holen und neu bauen – der alte Container läuft währenddessen weiter
  git merge -q --ff-only "$new"
  fix_owner
  log "Baue neues Image …"
  if ! compose build --build-arg "CM_GIT_COMMIT=$(short "$new")" "$SERVICE"; then
    git reset -q --hard "$old"; fix_owner
    die "Build fehlgeschlagen – Code auf $(short "$old") zurückgesetzt, der laufende CertManager ist unverändert"
  fi

  # 3. Umschalten und kontrollieren
  log "Starte neue Version …"
  compose up -d --no-build --no-deps "$SERVICE" >/dev/null
  if wait_healthy 180; then
    log "Update erfolgreich – CertManager $(short "$new") läuft"
  else
    log "Neue Version startet nicht – automatische Rückkehr zum Backup $bk"
    compose logs --tail 25 "$SERVICE" 2>&1 | sed 's/^/  /' || true
    git reset -q --hard "$old"; fix_owner
    docker image inspect "${img%:*}:rollback" >/dev/null 2>&1 && docker tag "${img%:*}:rollback" "$img"
    restore "$bk" no-safety
    docker image rm "${img%:*}:rollback" >/dev/null 2>&1 || true
    die "Update fehlgeschlagen – Stand vor dem Update ($(short "$old")) wiederhergestellt"
  fi
  docker image rm "${img%:*}:rollback" >/dev/null 2>&1 || true
  docker image prune -f >/dev/null 2>&1 || true

  # 4. Updater selbst geändert? Dann nach Abschluss neu bauen (eigener Hilfscontainer, da er sich sonst selbst beendet)
  if git diff --quiet "$old" "$new" -- updater/; then :; else
    if [ -n "${CM_UPDATER_DIR:-}" ]; then
      log "Updater wurde geändert – wird in wenigen Sekunden neu gebaut und gestartet"
      docker run -d --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$DIR:$DIR" -w "$DIR" -e "PWD=$DIR" \
        --entrypoint sh "$(compose config --images updater | head -n1)" \
        -c "sleep 8; docker compose up -d --build --no-deps updater" >/dev/null
    else
      log "Updater wurde geändert – neu bauen mit: docker compose up -d --build updater"
    fi
  fi
}

# ------------------------------------------------------------------ Sonstiges

status() {
  log "CertManager-Verzeichnis: $DIR"
  log "Code-Stand: $(short HEAD) ($(git log -1 --format='%cs %s' 2>/dev/null))"
  log "Container: $(is_running && echo läuft || echo gestoppt) · Image: $(image_name) · Volume: $(data_volume)"
  log "Backups: $(sorted_backups | wc -l) in $BACKUP_DIR (aufbewahrt: $KEEP)"
  check || true
}

setup_key() {
  mkdir -p "$DIR/.updater/ssh"
  if [ ! -f "$DIR/.updater/ssh/id_ed25519" ]; then
    ssh-keygen -q -t ed25519 -N "" -C "certmanager-updater@$(hostname)" -f "$DIR/.updater/ssh/id_ed25519"
  fi
  fix_owner
  echo
  echo "Öffentlicher Schlüssel – im Repository als Deploy Key (nur Lesen) hinterlegen"
  echo "(GitHub: Repository › Settings › Deploy keys › Add deploy key):"
  echo
  cat "$DIR/.updater/ssh/id_ed25519.pub"
  echo
  local url; url="$(git remote get-url origin 2>/dev/null || true)"
  if [[ "$url" == https://github.com/* ]]; then
    local ssh_url="git@github.com:${url#https://github.com/}"
    echo "Das Repository wird per HTTPS abgerufen. Für den Deploy Key auf SSH umstellen:"
    echo "  git remote set-url origin ${ssh_url%.git}.git"
  fi
}

# ------------------------------------------------------------------ Auftragsschleife (Updater-Container)

daemon() {
  command -v jq >/dev/null || die "jq fehlt (nur im Updater-Container nötig)"
  local q="${CM_UPDATER_DIR:?CM_UPDATER_DIR fehlt}"
  mkdir -p "$q"
  # Die Web-Oberfläche (Benutzer certmanager) legt hier Aufträge ab: Ordner gehört dem Besitzer des Volumes
  chown "$(stat -c '%u:%g' "$(dirname "$q")")" "$q" 2>/dev/null || true
  chmod 755 "$q"
  trap - EXIT
  set +e  # die Schleife darf an keinem Fehler sterben; jeder Auftrag läuft als eigener Prozess mit set -e
  log "Updater gestartet (Projekt $DIR, Aufträge $q)"
  local last_check=0 busy=false action="" started=0 finished=0 result="" message=""
  write_status() {
    jq -n --argjson alive "$(date +%s)" --argjson busy "$busy" --arg action "$action" --argjson started "$started" \
      --argjson finished "$finished" --arg result "$result" --arg message "$message" --argjson v "$CM_SCRIPT_VERSION" \
      '{alive:$alive, busy:$busy, action:$action, started:$started, finished:$finished, result:$result, message:$message, script_version:$v}' \
      > "$q/status.json.tmp" && chmod 644 "$q/status.json.tmp" && mv "$q/status.json.tmp" "$q/status.json"
  }
  write_backups() {
    local f arr="[]" m
    while IFS= read -r f; do
      m="$(tar xOf "$f" --wildcards '*/manifest.json' 2>/dev/null || echo '{}')"
      echo "$m" | jq -e . >/dev/null 2>&1 || m='{}'
      arr="$(jq -c --arg n "$(basename "$f" .tar)" --argjson size "$(stat -c %s "$f")" --argjson mtime "$(stat -c %Y "$f")" \
        --argjson m "$m" '. + [{file:$n, size:$size, mtime:$mtime} + $m]' <<< "$arr")"
    done < <(sorted_backups)
    local free; free=$(( $(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}') * 1024 ))
    jq -n --argjson b "$arr" --argjson free "$free" --argjson keep "$KEEP" --arg dir "$BACKUP_DIR" \
      '{backups:$b, free:$free, keep:$keep, dir:$dir}' > "$q/backups.json.tmp" && chmod 644 "$q/backups.json.tmp" && mv "$q/backups.json.tmp" "$q/backups.json"
  }
  write_check() {
    local ok=true err="" behind=0 commits="[]" cur remote=""
    cur="$(git rev-parse HEAD 2>/dev/null || echo)"
    if out="$( (fetch) 2>&1)"; then
      remote="$(git rev-parse '@{u}')"
      behind="$(git rev-list --count 'HEAD..@{u}')"
      commits="$(git log --format='%h%x09%cI%x09%s' 'HEAD..@{u}' | head -n 50 | jq -R -s -c 'split("\n") | map(select(length>0) | split("\t") | {sha:.[0], date:.[1], subject:(.[2:]|join("\t"))})')"
    else
      ok=false; err="$(echo "$out" | tail -n 3 | sed 's/^\[[^]]*\] //')"
    fi
    jq -n --argjson ok "$ok" --arg err "$err" --arg cur "$cur" --arg remote "$remote" --argjson behind "$behind" \
      --argjson commits "$commits" --argjson checked "$(date +%s)" --arg branch "$(git rev-parse --abbrev-ref HEAD)" \
      --arg subject "$(git log -1 --format=%s 2>/dev/null)" --arg date "$(git log -1 --format=%cI 2>/dev/null)" \
      '{ok:$ok, error:$err, current:$cur, current_subject:$subject, current_date:$date, remote:$remote, behind:$behind, commits:$commits, checked:$checked, branch:$branch}' \
      > "$q/check.json.tmp" && chmod 644 "$q/check.json.tmp" && mv "$q/check.json.tmp" "$q/check.json"
  }
  write_status; write_backups
  while true; do
    if [ -f "$q/request" ]; then
      mv "$q/request" "$q/request.taken"
      local a n note force
      a="$(sed -n 's/^action=//p' "$q/request.taken" | head -n1 | tr -cd 'a-z')"
      n="$(sed -n 's/^name=//p' "$q/request.taken" | head -n1 | tr -cd 'A-Za-z0-9._-')"
      note="$(sed -n 's/^note=//p' "$q/request.taken" | head -n1 | tr -d '\000-\037"\\`$' | cut -c1-200)"
      force="$(sed -n 's/^force=//p' "$q/request.taken" | head -n1)"
      rm -f "$q/request.taken"
      busy=true; action="$a${n:+ $n}"; started="$(date +%s)"; finished=0; result=""; message=""
      : > "$q/log.txt"; chmod 644 "$q/log.txt"
      write_status
      local rc=0 job=()
      case "$a" in
        check)   job=(check) ;;
        backup)  job=(backup "${note:-manuell (Web-Oberfläche)}") ;;
        update)  job=(update); [ "$force" = 1 ] && job+=(--force) ;;
        restore) job=(restore "$n") ;;
        delete)  job=(delete "$n") ;;
      esac
      if [ ${#job[@]} -gt 0 ]; then
        # eigener Prozess: set -e greift, und nach einem git pull läuft bereits die neue Fassung dieses Skripts
        LOGFILE="" bash "$DIR/cm.sh" "${job[@]}" >> "$q/log.txt" 2>&1 || rc=$?
      else
        echo "Unbekannter Auftrag: $a" >> "$q/log.txt"; rc=1
      fi
      busy=false; finished="$(date +%s)"
      if [ "$rc" = 0 ]; then result=ok; message="$(tail -n1 "$q/log.txt" | sed 's/^\[[^]]*\] //')"
      else result=error; message="$(grep -h 'FEHLER:' "$q/log.txt" | tail -n1 | sed 's/^\[[^]]*\] FEHLER: //')"; message="${message:-Fehler $rc}"; fi
      write_backups
      write_check; last_check="$(date +%s)"
      write_status
    fi
    if [ $(( $(date +%s) - last_check )) -ge 21600 ]; then  # alle 6 h nach Updates sehen
      write_check || true; last_check="$(date +%s)"
    fi
    write_status
    sleep 3
  done
}

usage() { sed -n '3,14p' "$DIR/cm.sh" | sed 's/^# \{0,1\}//'; }

main() {
  init
  local cmd="${1:-help}"; shift || true
  case "$cmd" in
    status)    status ;;
    check)     check ;;
    backup)    lock; backup "${*:-manuell (Konsole)}" ;;
    list)      list ;;
    restore)   [ -n "${1:-}" ] || die "Backup angeben (./cm.sh list)"; lock; restore "$1" ;;
    update)    lock; update "${1:-}" ;;
    delete)    [ -n "${1:-}" ] || die "Backup angeben"; delete "$1" ;;
    setup-key) setup_key ;;
    daemon)    daemon ;;
    *)         usage ;;
  esac
}

main "$@"; exit
