# An OpenSSH Server for the tests: BASE is debian:12 (9.2p1, sntrup761), ubuntu:24.04 (9.6p1, sntrup761) or
# debian:13 (10.0p1, mlkem768). It also serves a Unix echo socket for the stream-local tests. The tests refuse
# Servers on purpose, which OpenSSH 9.8 and later penalise: PerSourcePenalties is off where sshd knows it.
# A second sshd on port 2223 offers only classical key exchange, which the client must refuse.
ARG BASE=debian:12
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server socat && rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh \
	&& rm -f /etc/ssh/ssh_host_* && ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key \
	&& printf 'HostKey /etc/ssh/ssh_host_ed25519_key\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nLogLevel VERBOSE\n' > /etc/ssh/sshd_config.d/test.conf \
	&& echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config.d/test.conf \
	&& (/usr/sbin/sshd -t 2>/dev/null || sed -i '/PerSourcePenalties/d' /etc/ssh/sshd_config.d/test.conf)
COPY authorized_keys /root/.ssh/authorized_keys
CMD socat UNIX-LISTEN:/tmp/echo.sock,fork,mode=666 EXEC:cat & /usr/sbin/sshd -p 2223 -o KexAlgorithms=curve25519-sha256 \
	&& exec /usr/sbin/sshd -D -e
