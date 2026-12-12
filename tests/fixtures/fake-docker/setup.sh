#!/bin/sh
# Prepares the fake Docker state and matching directories for tests.
# Usage: setup.sh <state dir> (default /tmp/fake-docker)
set -eu
D=${1:-/tmp/fake-docker}
H=$(cd "$(dirname "$0")" && pwd)
rm -rf "$D" /srv/fixture
mkdir -p "$D"
cp "$H"/containers.tab "$H"/inspect.json "$H"/volumes.txt "$H"/volumes.json "$H"/compose-config.json "$H"/compose-config-queue.json "$D"/
: > "$D/calls.log"
R=/srv/fixture
mkdir -p $R/stacks/webapp $R/configs/webapp $R/secrets/webapp $R/build/webapp \
  $R/docker-data/volumes/webapp_data/_data/config $R/docker-data/volumes/webapp_db/_data $R/docker-data/volumes/anon/_data $R/docker-data/volumes/orphan_data/_data
echo "services: {}" > $R/stacks/webapp/compose.yml
echo "services: {}" > $R/stacks/webapp/compose.override.yml
echo "APP_ENV=1" > $R/stacks/webapp/.env
echo "A=1" > $R/stacks/webapp/app.env
echo "B=1" > $R/stacks/webapp/db.env
echo "s3cret" > $R/secrets/webapp/db_password
chmod 600 $R/secrets/webapp/db_password
echo "memory_limit=1G" > $R/configs/webapp/php.ini
echo "FROM webapp:29" > $R/build/webapp/Dockerfile
echo "<?php \$CONFIG = [];" > $R/docker-data/volumes/webapp_data/_data/config/app.conf
echo "ibdata" > $R/docker-data/volumes/webapp_db/_data/ibdata1
mkdir -p $R/stacks/queue $R/docker-data/volumes/queue_spool/_data/inbox $R/docker-data/volumes/queue_cache/_data
echo "services: {}" > $R/stacks/queue/compose.yml
echo "UPSTREAM=upstream.example.org" > $R/stacks/queue/queue.env
echo "queued" > $R/docker-data/volumes/queue_spool/_data/inbox/msg1
echo "cache" > $R/docker-data/volumes/queue_cache/_data/dump.rdb
