#!/bin/sh
# Run the passive baseline only, in a private loopback namespace with an ephemeral café DB.
set -eu
cd "$(dirname "$0")/.."
docker info --format '{{.ServerVersion}}' >/dev/null
output=${1:-evidence/scans/zap}
mkdir -p "$output"
output=$(cd "$output" && pwd)
docker pull ghcr.io/zaproxy/zaproxy:stable
docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/zaproxy/zaproxy:stable > "$output/zap-image.txt"

context=$(mktemp -d)
container=''
cleanup() {
    if [ -n "$container" ]; then docker rm -f "$container" >/dev/null 2>&1 || :; fi
    rm -f "$context"/*.py "$context/security.js" "$context/requirements.txt" "$context/Dockerfile"
    rmdir "$context"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp app.py auth_security.py authorization.py authorization_demo.py blue_security.py passkey_security.py saml_security.py security.js requirements.txt "$context/"
(cd "$context" && shasum -a 256 app.py auth_security.py authorization.py authorization_demo.py \
    blue_security.py passkey_security.py saml_security.py security.js requirements.txt) > "$output/source-sha256.txt"
cat > "$context/Dockerfile" <<'DOCKER'
FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py security.js ./
ENV SECURESHOP_DB=/tmp/scan.sqlite SECURESHOP_PORT=8000 SECURESHOP_HOST=127.0.0.1
USER 65534:65534
CMD ["python", "app.py"]
DOCKER
image=$(docker build -q "$context")
container=$(docker run -d --network none --cap-drop ALL --security-opt no-new-privileges "$image")
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if docker exec "$container" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/static/style.css', timeout=2).close()" 2>/dev/null; then
        status=0
        docker run --rm --network "container:$container" --cap-drop ALL --security-opt no-new-privileges \
          --mount "type=bind,source=$output,target=/zap/wrk" ghcr.io/zaproxy/zaproxy:stable \
          zap-baseline.py -t http://127.0.0.1:8000/ -m 1 -T 4 -r zap.html -J zap.json -s \
          > "$output/zap-console.txt" 2>&1 || status=$?
        printf '%s\n' "$status" > "$output/zap-exit.txt"
        exit "$status"
    fi
    sleep 1
done
docker logs "$container" >&2
exit 3
