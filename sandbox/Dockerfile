FROM ubuntu:24.04
RUN command -v python3 >/dev/null || (apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*)
COPY helper.py /agentbox/helper.py
RUN chmod 755 /agentbox && chmod 644 /agentbox/helper.py
