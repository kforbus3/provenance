# Provenance ansible-runner sidecar: validates/lints (and, later, runs)
# Ansible playbooks on behalf of the backend. Kept separate from the Go backend
# so Python + Ansible never bloat or run in the main API container.
FROM python:3.12-slim

# openssh-client for ProxyJump through the Provenance jump host; sshpass so Ansible can
# authenticate hosts that use a vaulted PASSWORD (network gear, appliances) — for
# vaulted SSH-key and Provenance-cert hosts it is unused.
# tini as PID 1: the app reaps its OWN children, but a playbook run that dies on
# timeout can orphan its ssh forks onto PID 1, and a process that is PID 1 without
# an init never reaps them -- that is how this container once accumulated 500+
# zombies. tini also forwards signals to uvicorn (docker stop stays graceful).
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Network-device support: the community.routeros collection (MikroTik) + its
# ansible.netcommon dependency (the network_cli connection). Installed to the system
# collections path so it's found regardless of HOME. Lets playbooks use the proper
# RouterOS modules instead of raw SSH commands.
RUN ansible-galaxy collection install --collections-path /usr/share/ansible/collections \
      community.routeros ansible.netcommon

COPY app.py /app/app.py

# Run as an unprivileged user; the runner never needs root.
RUN useradd --create-home --uid 10001 runner
USER runner

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"

ENTRYPOINT ["tini", "--"]
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
