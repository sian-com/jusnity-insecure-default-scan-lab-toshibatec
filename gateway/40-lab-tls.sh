#!/bin/sh
# 起動のたびに、このコンテナの中だけで使う教材用の自己署名証明書を作る。
# 鍵はコンテナの中にだけ置き、リポジトリ・イメージには入れない。
# スクリプト（reproduce.sh・verify_fixed.sh）は証明書（公開部分）だけを取り出して検証に使う。
set -eu

TLS_DIR=/etc/nginx/tls
if [ ! -s "$TLS_DIR/lab-cert.pem" ] || [ ! -s "$TLS_DIR/lab-key.pem" ]; then
  mkdir -p "$TLS_DIR"
  umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj "/CN=jusnity-scan-lab-local" \
    -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
    -addext "keyUsage=critical,digitalSignature,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "$TLS_DIR/lab-key.pem" -out "$TLS_DIR/lab-cert.pem" 2>/dev/null
  chmod 0644 "$TLS_DIR/lab-cert.pem"
  echo "40-lab-tls.sh: generated a lab-only self-signed certificate"
fi
