    FROM debian:12-slim AS server

    # Debian generates keys on package installation; discard them before saving the layer.
    RUN apt-get update \
        && apt-get install -y --no-install-recommends openssh-server \
        && rm -rf /var/lib/apt/lists/* \
        && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
        && useradd --create-home --shell /bin/sh reg-user \
        && echo 'reg-user:ssh-lab-only-42' | chpasswd

    COPY sshd_config /etc/ssh/sshd_config

    # Initialize the session accounting file normally created by the OS at boot.
    CMD ["/bin/sh", "-ec", "mkdir -p /run/sshd; \
        rm -f /run/sshd/sshd.pid; \
        touch /run/utmp; \
        ssh-keygen -A; \ 
        exec /usr/sbin/sshd -D -e"]
    #ssh-keygen -A; Generates missing SSH host keys
    FROM debian:12-slim AS client

    RUN apt-get update \
        && apt-get install -y --no-install-recommends openssh-client sshpass\
        && rm -rf /var/lib/apt/lists/*

    CMD ["sleep", "infinity"]
