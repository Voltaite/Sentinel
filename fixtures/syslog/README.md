# Syslog TLS test fixtures

Key material for `crates/sentinel/tests/syslog_sender.rs` only. It is a test
CA and a server certificate for `127.0.0.1`/`localhost`; never copy it into a
deployment.

Regenerate with:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca-key.pem -out ca-cert.pem \
    -days 3650 -subj "/CN=Sentinel Test Syslog CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout server-key.pem -out server.csr \
    -subj "/CN=sentinel-test-syslog"
printf "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out server-cert.pem -days 3650 -extfile ext.cnf
rm -f server.csr ext.cnf ca-cert.srl
```
