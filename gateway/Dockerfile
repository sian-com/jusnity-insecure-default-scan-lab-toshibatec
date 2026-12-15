FROM nginx:1.27-alpine

# 教材用の自己署名証明書を起動時に作るためだけに openssl を入れる（鍵はリポジトリにもイメージにも入れない）
RUN apk add --no-cache openssl

COPY 40-lab-tls.sh /docker-entrypoint.d/40-lab-tls.sh
COPY nginx.conf /etc/nginx/conf.d/default.conf
RUN chmod 0755 /docker-entrypoint.d/40-lab-tls.sh
