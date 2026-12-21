FROM alpine:3.20
RUN apk add --no-cache openssh openssh-sftp-server vsftpd bash coreutils
RUN adduser -D -s /bin/bash testuser && echo 'testuser:test pass!123' | chpasswd
RUN ssh-keygen -A
RUN mkdir -p /etc/vsftpd && printf '%s\n' \
  listen=YES listen_ipv6=NO anonymous_enable=NO local_enable=YES write_enable=YES \
  local_umask=022 seccomp_sandbox=NO allow_writeable_chroot=YES chroot_local_user=YES \
  pasv_enable=YES pasv_min_port=21100 pasv_max_port=21110 pasv_address=127.0.0.1 \
  background=NO > /etc/vsftpd/vsftpd.conf
RUN printf '%s\n' 'PasswordAuthentication yes' 'PermitRootLogin no' 'Subsystem sftp /usr/lib/ssh/sftp-server' > /etc/ssh/sshd_config.d/test.conf || true
# The public halves of src/ssh/testkeys, for the key login checks.
COPY authorized_keys /home/testuser/.ssh/authorized_keys
RUN chown -R testuser:testuser /home/testuser/.ssh && chmod 700 /home/testuser/.ssh && chmod 600 /home/testuser/.ssh/authorized_keys
COPY start.sh /start.sh
RUN chmod +x /start.sh
CMD ["/start.sh"]
