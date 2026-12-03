# Certificate fixtures

Certificates and one public key only. No private key is kept in the repository.
Made with OpenSSL 4.1.0. Any supported OpenSSL from 3.5 LTS on can make them
(ML-DSA needs 3.5 or newer). Supported series: https://openssl-library.org/source/

Run the commands in a temporary directory (`cd "$(mktemp -d)"`), copy the `.crt`, `.pem`
and `.pub` files out, and delete the directory. The private keys stay there.

```sh
# rsa-ca.crt: a CA
openssl req -x509 -newkey rsa:2048 -noenc -keyout rsa-ca.key -out rsa-ca.crt -subj "/CN=Example RSA CA" -days 36500 -sha256 -addext basicConstraints=critical,CA:TRUE
printf 'basicConstraints=CA:FALSE\n' > leaf.ext

# rsa2048-leaf.crt and rsa2048-leaf-renewed.crt: two leaves with different names and dates
for n in leaf leaf-renewed; do openssl req -new -newkey rsa:2048 -noenc -keyout $n.key -out $n.csr -subj "/CN=$n.example.com"; done
openssl x509 -req -in leaf.csr -CA rsa-ca.crt -CAkey rsa-ca.key -CAcreateserial -days 36500 -sha256 -extfile leaf.ext -out rsa2048-leaf.crt
openssl x509 -req -in leaf-renewed.csr -CA rsa-ca.crt -CAkey rsa-ca.key -CAcreateserial -days 30000 -sha256 -extfile leaf.ext -out rsa2048-leaf-renewed.crt

# ec-p256-leaf.crt: self-signed
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout ec.key -out ec-p256-leaf.crt -subj "/CN=ec.example.com" -days 36500 -sha256 -addext basicConstraints=critical,CA:FALSE

# mldsa65-leaf-by-mldsa-ca.crt and mldsa65-leaf-by-rsa-ca.crt: the same ML-DSA-65 leaf key and request
openssl req -x509 -newkey mldsa65 -noenc -keyout mlca.key -out mldsa-ca.crt -subj "/CN=Example ML-DSA CA" -days 36500 -addext basicConstraints=critical,CA:TRUE
openssl req -new -newkey mldsa65 -noenc -keyout ml.key -out ml.csr -subj "/CN=pq.example.com"
openssl x509 -req -in ml.csr -CA mldsa-ca.crt -CAkey mlca.key -CAcreateserial -days 36500 -extfile leaf.ext -out mldsa65-leaf-by-mldsa-ca.crt
openssl x509 -req -in ml.csr -CA rsa-ca.crt -CAkey rsa-ca.key -CAcreateserial -days 36500 -sha256 -extfile leaf.ext -out mldsa65-leaf-by-rsa-ca.crt

# bundle-6-cas.pem: three RSA and three P-384 self-signed CAs
: > bundle-6-cas.pem
for i in 1 2 3; do
  openssl req -x509 -newkey rsa:2048 -noenc -keyout b.key -subj "/CN=Bundle RSA CA $i" -days 36500 -sha256 -addext basicConstraints=critical,CA:TRUE >> bundle-6-cas.pem
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -keyout b.key -subj "/CN=Bundle EC CA $i" -days 36500 -sha384 -addext basicConstraints=critical,CA:TRUE >> bundle-6-cas.pem
done

# id_rsa.pub: the public half only (id_rsa itself is not kept)
ssh-keygen -q -t rsa -b 2048 -N '' -C example -f id_rsa

# garbage.pem: a certificate block around text that is not a certificate
printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf 'not a certificate' | base64)" > garbage.pem
```

An EC certificate signed with SHA3-256, whose signature OID is not in the ontology:

```sh
# ec-sha3-leaf.crt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout k.key -out ec-sha3-leaf.crt -subj "/CN=sha3.example.com" -days 36500 -sha3-256 -addext basicConstraints=critical,CA:FALSE
```
