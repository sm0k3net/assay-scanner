# Aegis scanner toolchain — Kali rolling with every supported tool.
# Build:  docker build -f docker/aegis-tools.Dockerfile -t aegis-tools:latest .
# Run:    docker run -d --name aegis-tools --add-host=host.docker.internal:host-gateway aegis-tools:latest
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap nuclei sqlmap hydra ffuf zaproxy exploitdb nikto whatweb subfinder \
      wapiti amass dnsx naabu \
      coreutils python3 curl ca-certificates jq \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Nuclei templates (best effort; scanning still works without them).
RUN nuclei -update-templates -silent || true

# Keep the container alive for `docker exec` driven scans.
CMD ["sleep", "infinity"]
