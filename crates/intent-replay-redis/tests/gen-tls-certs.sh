#!/bin/sh
# Writes a throwaway CA (ca.crt) and a server certificate for `localhost`
# (redis.crt, redis.key) into the given directory, valid for one day.
# For tests only: redis.key is world-readable so a container can load it.
set -eu
dir=${1:?usage: gen-tls-certs.sh DIR}
mkdir -p "$dir"
cd "$dir"
cat > ca.cnf <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ca
prompt = no
[dn]
CN = intent test CA
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
CNF
cat > leaf.ext <<'EXT'
basicConstraints = critical, CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
EXT
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 1 -config ca.cnf -out ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out redis.key
openssl req -new -key redis.key -subj "/CN=localhost" -out redis.csr
openssl x509 -req -in redis.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 1 -sha256 -extfile leaf.ext -out redis.crt
rm -f ca.key ca.cnf ca.srl leaf.ext redis.csr
chmod 755 .
chmod 644 ca.crt redis.crt redis.key
