# An OpenSSH Server for the tests: BASE is debian:12 (9.2p1, sntrup761), ubuntu:24.04 (9.6p1, sntrup761) or
# debian:13 (10.0p1, mlkem768). It also serves a Unix echo socket and a loopback-only HTTPS endpoint. The tests refuse
# Servers on purpose, which OpenSSH 9.8 and later penalise: PerSourcePenalties is off where sshd knows it.
# A second sshd on port 2223 offers only classical key exchange, which the client must refuse.
ARG BASE=debian:12
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssl socat && rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh \
	&& rm -f /etc/ssh/ssh_host_* \
	&& ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key \
	&& ssh-keygen -q -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa_key \
	&& ssh-keygen -q -t rsa -b 3072 -N '' -f /etc/ssh/ssh_host_rsa_key \
	&& printf 'HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_rsa_key\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nLogLevel VERBOSE\n' > /etc/ssh/sshd_config.d/test.conf \
	&& echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config.d/test.conf \
	&& (/usr/sbin/sshd -t 2>/dev/null || sed -i '/PerSourcePenalties/d' /etc/ssh/sshd_config.d/test.conf)
COPY authorized_keys /root/.ssh/authorized_keys
WORKDIR /srv
RUN printf 'HTTP/1.0 200 OK\r\n\r\n' > response && truncate -s 8M response
RUN echo 'healthy' > health && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-days 3650 -subj /CN=service.test -addext subjectAltName=DNS:service.test -keyout /server.key -out /server.crt
CMD openssl s_server -quiet -accept 127.0.0.1:8443 -cert /server.crt -key /server.key -WWW & \
	socat TCP4-LISTEN:8080,bind=127.0.0.1,fork EXEC:'wc -c' & \
	socat TCP4-LISTEN:8081,bind=127.0.0.1,fork EXEC:'head -c 8388608 /dev/zero' & \
	socat UNIX-LISTEN:/tmp/http.sock,fork SYSTEM:'read request; cat /srv/response' & \
	socat UNIX-LISTEN:/tmp/echo.sock,fork,mode=666 EXEC:cat & /usr/sbin/sshd -p 2223 -o KexAlgorithms=curve25519-sha256 \
	&& exec /usr/sbin/sshd -D -e
