#!/usr/bin/env bash
set -Eeuo pipefail
cargo test --locked -p connect-hub-server --test sqlite_snapshot
pg_bin=$(pg_config --bindir 2>/dev/null || true)
if [[ ! -x "$pg_bin/initdb" ]]; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends postgresql
    pg_bin=$(find /usr/lib/postgresql -type f -name initdb -printf '%h\n' | sort -V | tail -1)
fi
test -x "$pg_bin/initdb"
root=$(mktemp -d "${RUNNER_TEMP:-/tmp}/ch-pg.XXXXXX")
trap '"$pg_bin/pg_ctl" -D "$root/data" -m fast stop >/dev/null 2>&1 || true; rm -rf "$root"' EXIT
mkdir -m 700 "$root/socket"
"$pg_bin/initdb" -D "$root/data" --auth-local=trust --auth-host=reject --username="$(id -un)" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Disposable database CA' -addext 'basicConstraints=critical,CA:TRUE' -keyout "$root/ca.key" -out "$root/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout "$root/server.key" -out "$root/server.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:localhost' 'extendedKeyUsage=serverAuth' 'basicConstraints=critical,CA:FALSE' >"$root/server.ext"
openssl x509 -req -days 1 -in "$root/server.csr" -CA "$root/ca.crt" -CAkey "$root/ca.key" -CAcreateserial -extfile "$root/server.ext" -out "$root/server.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Wrong CA' -addext 'basicConstraints=critical,CA:TRUE' -keyout "$root/wrong.key" -out "$root/wrong.crt" >/dev/null 2>&1
chmod 600 "$root/server.key"
# Intentionally isolated loopback TCP; production access must require TLS.
sed -i '1i hostssl all ch_fixture 127.0.0.1/32 scram-sha-256' "$root/data/pg_hba.conf"
"$pg_bin/pg_ctl" -D "$root/data" -l "$root/server.log" -o "-c listen_addresses=127.0.0.1 -k '$root/socket' -p 55439 -c ssl=on -c ssl_cert_file='$root/server.crt' -c ssl_key_file='$root/server.key'" -w start
"$pg_bin/psql" -h "$root/socket" -p 55439 -d postgres -v ON_ERROR_STOP=1 -c "CREATE ROLE ch_fixture LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'disposable-fixture-password'"
for database in ch_fixture_db ch_tls_db ch_restore_db; do "$pg_bin/createdb" -h "$root/socket" -p 55439 -O ch_fixture "$database"; done
export CONNECT_HUB_PG_TEST_SOCKET="$root/socket" CONNECT_HUB_PG_TEST_PORT=55439 CONNECT_HUB_PG_TEST_CA="$root/ca.crt" CONNECT_HUB_PG_TEST_WRONG_CA="$root/wrong.crt"
export PGPASSWORD=disposable-fixture-password
cargo test --locked -p connect-hub-server --test postgres_live -- --ignored --test-threads=1
